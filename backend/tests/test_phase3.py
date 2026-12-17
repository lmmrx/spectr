"""Change tracking, scan comparison, monitoring, retention, export, deletion, merge, manual evidence."""

import json
from datetime import datetime, timedelta, UTC

import pytest
from conftest import FakeExecutor, approve, start_scan
from sqlalchemy import func, select

from spectr import settings_store
from spectr.db.models import (
    AuditEvent,
    Device,
    DeviceObservation,
    MetricSample,
    MonitorTarget,
    Subnet,
)
from spectr.discovery.nmap_runner import ExecResult
from spectr.maintenance.retention import apply_retention
from spectr.monitoring.service import build_monitor_args
from spectr.topology.service import add_evidence


def nmap_xml(hosts: list[tuple[str, str | None, int | None]], finished: bool = True) -> bytes:
    """hosts: (ip, mac, srtt_microseconds)"""
    parts = ['<?xml version="1.0"?><nmaprun version="7.95">']
    for ip, mac, srtt in hosts:
        parts.append(f'<host><status state="up" reason="echo-reply"/><address addr="{ip}" addrtype="ipv4"/>')
        if mac:
            parts.append(f'<address addr="{mac}" addrtype="mac"/>')
        if srtt is not None:
            parts.append(f'<times srtt="{srtt}" rttvar="100" to="100000"/>')
        parts.append("</host>")
    if finished:
        parts.append('<runstats><finished exit="success"/></runstats>')
    parts.append("</nmaprun>")
    return "".join(parts).encode()


class SwitchableExecutor(FakeExecutor):
    def set(self, stdout: bytes, **kw):
        self.result = ExecResult(stdout=stdout, stderr_tail="", returncode=kw.pop("returncode", 0), **kw)


def _wait(c):
    assert c.app.state.scan_manager.wait(15)


def _scan(c, xml: bytes, target="192.168.10.0/24"):
    c._ex.set(xml)
    r = start_scan(c, target)
    assert r.status_code == 202, r.text
    _wait(c)
    return r.json()["id"]


@pytest.fixture
def c(make_client):
    ex = SwitchableExecutor()
    client = make_client(ex)
    client._ex = ex
    approve(client)
    return client


def _db(c):
    return c.app.state.session_factory()


# ------------------------------------------------------------------ changes and scan comparison


def test_changes_and_scan_comparison(c):
    s1 = _scan(c, nmap_xml([("192.168.10.5", "00:11:22:33:44:01", None), ("192.168.10.6", "00:11:22:33:44:02", None)]))
    s2 = _scan(c, nmap_xml([("192.168.10.9", "00:11:22:33:44:01", None), ("192.168.10.7", "00:11:22:33:44:03", None)]))

    diff = c.get(f"/api/scans/{s2}/changes").json()
    assert diff["previous_scan_id"] == s1 and diff["comparable"]
    assert [d["ip"] for d in diff["new_since_previous"]] == ["192.168.10.7"]
    assert [d["ip"] for d in diff["not_seen_since_previous"]] == ["192.168.10.6"]
    assert [(x["change_type"], x["old_value"], x["new_value"]) for x in diff["field_changes"]] == [
        ("ip_changed", "192.168.10.5", "192.168.10.9")
    ]
    first = c.get(f"/api/scans/{s1}/changes").json()
    assert not first["comparable"] and "No earlier" in first["reason"] and len(first["first_seen"]) == 2

    feed = c.get("/api/changes", params={"include_first_seen": False}).json()
    assert feed["total"] == 1 and feed["items"][0]["change_type"] == "ip_changed"
    dev = next(d for d in c.get("/api/devices").json()["items"] if d["mac"] == "00:11:22:33:44:01")
    assert [ch["change_type"] for ch in c.get(f"/api/devices/{dev['id']}").json()["changes"]] == ["ip_changed", "first_seen"]


def test_incomplete_scan_is_not_compared(c):
    _scan(c, nmap_xml([("192.168.10.5", "00:11:22:33:44:01", None)]))
    s2 = _scan(c, nmap_xml([("192.168.10.6", "00:11:22:33:44:02", None)], finished=False))
    diff = c.get(f"/api/scans/{s2}/changes").json()
    assert not diff["comparable"] and "incomplete" in diff["reason"]
    assert diff["not_seen_since_previous"] == []


# ------------------------------------------------------------------ monitoring


def _monitored(c, n=2):
    _scan(c, nmap_xml([(f"192.168.10.{i}", f"00:11:22:33:44:0{i}", None) for i in range(1, n + 1)]))
    ids = [d["id"] for d in sorted(c.get("/api/devices").json()["items"], key=lambda d: d["last_ip"])]
    for i in ids:
        assert c.post("/api/monitoring/targets", json={"device_id": i}).status_code == 201
    return ids


def _enable(c, **kw):
    body = {"enabled": True, "interval_seconds": 300, "failure_threshold": 2, "confirm": "ENABLE", **kw}
    return c.post("/api/monitoring/config", json=body)


def test_monitoring_off_by_default_and_needs_confirmation(c):
    m = c.get("/api/monitoring").json()
    assert m["enabled"] is False and m["targets"] == []
    r = _enable(c, confirm="yes")
    assert r.status_code == 400 and r.json()["error"]["code"] == "confirmation_required"
    assert _enable(c).json()["enabled"] is True
    actions = [e["action"] for e in c.get("/api/audit").json()["items"]]
    assert "monitoring.enable" in actions


def test_monitoring_paused_on_startup(c, settings):
    _enable(c)
    from spectr.api.app import create_app
    from fastapi.testclient import TestClient

    app2 = create_app(settings, executor_factory=FakeExecutor, configure_logs=False, start_worker=False)
    with TestClient(app2, base_url="http://127.0.0.1:8765") as c2:
        c2.get("/api/session")
        m = c2.get("/api/monitoring").json()
        assert m["enabled"] is False and "Paused automatically" in m["paused_reason"]


def test_target_must_be_in_scope_and_unique(c):
    ids = _monitored(c, 1)
    assert c.post("/api/monitoring/targets", json={"device_id": ids[0]}).status_code == 409
    assert c.post("/api/monitoring/targets", json={"device_id": 999}).status_code == 404
    with _db(c) as s:
        s.add(Device(identity_key="ip:10.99.0.5", identity_basis="ip_only", last_ip="10.99.0.5",
                     first_seen=datetime.now(UTC), last_seen=datetime.now(UTC)))
        s.commit()
        outside = s.scalar(select(Device.id).where(Device.last_ip == "10.99.0.5"))
    r = c.post("/api/monitoring/targets", json={"device_id": outside})
    assert r.status_code == 400 and r.json()["error"]["code"] == "not_approved"


def test_monitor_cycle_reachable_and_unreachable(c):
    a, b = _monitored(c, 2)
    _enable(c)  # threshold 2
    mon = c.app.state.monitor
    c._ex.set(nmap_xml([("192.168.10.1", "00:11:22:33:44:01", 1500)]))
    res = mon.run_cycle()
    assert res.ran and res.checked == 2 and res.reachable == 1
    states = {t["device_id"]: t for t in c.get("/api/monitoring").json()["targets"]}
    assert states[a]["state"] == "reachable" and states[a]["last_rtt_ms"] == 1.5
    assert states[b]["state"] == "not_responding" and states[b]["consecutive_failures"] == 1
    assert c._ex.calls[-1][-2:] == ["192.168.10.1", "192.168.10.2"]

    mon.run_cycle()
    states = {t["device_id"]: t for t in c.get("/api/monitoring").json()["targets"]}
    assert states[b]["state"] == "unreachable" and states[b]["consecutive_failures"] == 2

    metrics = c.get(f"/api/devices/{a}/metrics").json()
    assert metrics["monitored"] and metrics["points"][-1]["reachable"] == 1.0 and metrics["points"][-1]["rtt_ms"] == 1.5
    assert {p["reachable"] for p in c.get(f"/api/devices/{b}/metrics").json()["points"]} == {0.0}


@pytest.mark.parametrize(
    "kw",
    [
        {"returncode": 1},
        {"timed_out": True, "returncode": None},
        {"cancelled": True, "returncode": None},
    ],
)
def test_failed_check_records_nothing(c, kw):
    _monitored(c, 1)
    c._ex.set(b"", **kw)
    res = c.app.state.monitor.run_cycle()
    assert not res.ran and "no results recorded" in res.message
    with _db(c) as s:
        assert s.scalar(select(func.count(MetricSample.id))) == 0
        assert s.scalar(select(MonitorTarget)).consecutive_failures == 0


def test_truncated_check_output_records_nothing(c):
    _monitored(c, 1)
    c._ex.set(nmap_xml([("192.168.10.1", None, 100)], finished=False))
    assert not c.app.state.monitor.run_cycle().ran


def test_identity_mismatch_not_counted_as_reachable(c):
    (a,) = _monitored(c, 1)
    c._ex.set(nmap_xml([("192.168.10.1", "00:AA:BB:CC:DD:EE", 900)]))
    c.app.state.monitor.run_cycle()
    t = c.get("/api/monitoring").json()["targets"][0]
    assert t["state"] == "identity_mismatch"
    assert c.get(f"/api/devices/{a}/metrics").json()["points"] == []


def test_revoked_scope_skips_target(c):
    _monitored(c, 1)
    scope = c.get("/api/scopes").json()[0]
    c.post(f"/api/scopes/{scope['id']}/revoke", json={})
    calls = len(c._ex.calls)
    res = c.app.state.monitor.run_cycle()
    assert not res.ran and len(c._ex.calls) == calls  # nothing probed
    assert c.get("/api/monitoring").json()["targets"][0]["state"] == "skipped_out_of_scope"


def test_monitoring_and_scans_never_overlap(make_client):
    ex = SwitchableExecutor(block=True)
    c = make_client(ex)
    approve(c)
    with c.app.state.session_factory() as s:
        s.add(Device(identity_key="mac:00:11:22:33:44:01", identity_basis="mac", mac="00:11:22:33:44:01",
                     last_ip="192.168.10.1", first_seen=datetime.now(UTC), last_seen=datetime.now(UTC)))
        s.commit()
        dev_id = s.scalar(select(Device.id))
    c.post("/api/monitoring/targets", json={"device_id": dev_id})
    job = start_scan(c).json()
    ex.started.wait(5)
    res = c.app.state.monitor.run_cycle()
    assert not res.ran and "scan is running" in res.message
    c.post(f"/api/scans/{job['id']}/cancel", json={})
    _wait(c)

    # And the other way round: a scan is refused while a check holds the gate.
    assert c.app.state.gate.try_acquire("monitoring")
    r = start_scan(c)
    assert r.status_code == 409 and "monitoring check" in r.json()["error"]["message"]
    c.app.state.gate.release("monitoring")


def test_tick_schedule(c):
    _monitored(c, 1)
    mon = c.app.state.monitor
    c._ex.set(nmap_xml([("192.168.10.1", "00:11:22:33:44:01", 500)]))
    now = datetime.now(UTC)
    assert mon.tick(now) is None  # disabled
    _enable(c, interval_seconds=600)
    assert mon.tick(now).ran
    assert mon.tick(now + timedelta(seconds=599)) is None
    assert mon.tick(now + timedelta(seconds=601)).ran


def test_check_now_and_monitor_args():
    with pytest.raises(ValueError):
        build_monitor_args(["192.168.10.1", "-oN /tmp/x"], type("S", (), {"nmap_max_retries": 1, "monitor_host_timeout_seconds": 10, "nmap_max_rate": 50})())


def test_check_now_endpoint(c):
    _monitored(c, 1)
    c._ex.set(nmap_xml([("192.168.10.1", "00:11:22:33:44:01", 500)]))
    r = c.post("/api/monitoring/check-now", json={}).json()
    assert r["check_result"]["ran"] and r["targets"][0]["state"] == "reachable"


def test_remove_target(c):
    (a,) = _monitored(c, 1)
    assert c.post(f"/api/monitoring/targets/{a}/remove", json={}).json()["targets"] == []
    assert c.post(f"/api/monitoring/targets/{a}/remove", json={}).status_code == 404


# ------------------------------------------------------------------ retention


def test_retention(c):
    _scan(c, nmap_xml([("192.168.10.1", "00:11:22:33:44:01", None), ("192.168.10.2", "00:11:22:33:44:02", None)]))
    old = datetime.now(UTC) - timedelta(days=400)
    with _db(c) as s:
        d = s.scalar(select(Device).where(Device.last_ip == "192.168.10.2"))
        d.last_seen = old
        s.add(AuditEvent(actor="x", action="old.event", outcome="success", occurred_at=old, details={}))
        s.add(AuditEvent(actor="x", action="recent.event", outcome="success",
                         occurred_at=datetime.now(UTC) - timedelta(days=60), details={}))
        s.commit()
        policy = settings_store.RetentionPolicy(stale_devices_days=90, audit_days=90)
        counts = apply_retention(s, policy, datetime.now(UTC))
        s.commit()
        assert counts["devices"] == 1 and counts["audit_events"] == 1
        assert s.scalar(select(func.count(Device.id))) == 1
        assert s.scalar(select(func.count(DeviceObservation.id))) == 1  # cascaded
        assert s.scalar(select(func.count(Subnet.id))) == 1  # scopes untouched
        assert s.scalar(select(AuditEvent).where(AuditEvent.action == "recent.event")) is not None


def test_retention_policy_limits(c):
    r = c.post("/api/data/retention", json={"policy": {"audit_days": 10}})
    assert r.status_code == 422
    r = c.post("/api/data/retention", json={"policy": {"observations_days": None, "metrics_days": 7}})
    assert r.status_code == 200 and r.json()["policy"]["observations_days"] is None
    assert c.post("/api/data/retention/run", json={}).status_code == 200


# ------------------------------------------------------------------ export / delete / erase


def test_export_requires_acknowledgement(c):
    r = c.post("/api/data/export", json={"format": "json", "sections": ["devices"], "acknowledge_sensitive": False})
    assert r.status_code == 400 and r.json()["error"]["code"] == "acknowledgement_required"


def test_export_json_and_audit(c):
    _scan(c, nmap_xml([("192.168.10.1", "00:11:22:33:44:01", None)]))
    r = c.post("/api/data/export", json={"format": "json", "sections": ["devices", "scans", "audit"], "acknowledge_sensitive": True})
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    assert r.headers["cache-control"] == "no-store"
    data = json.loads(r.content)
    assert len(data["devices"]) == 1 and "identity_key" not in data["devices"][0] and "scans" in data
    assert "observations" not in data
    assert any(e["action"] == "data.export" for e in c.get("/api/audit").json()["items"])


def test_export_csv_escapes_formulas(c):
    with _db(c) as s:
        now = datetime.now(UTC)
        s.add(Device(identity_key="ip:192.168.10.3", identity_basis="ip_only", last_ip="192.168.10.3",
                     vendor="=HYPERLINK(\"http://x\")", first_seen=now, last_seen=now))
        s.commit()
    r = c.post("/api/data/export", json={"format": "csv", "sections": ["devices"], "acknowledge_sensitive": True})
    assert r.status_code == 200 and "'=HYPERLINK" in r.text
    r = c.post("/api/data/export", json={"format": "csv", "sections": ["audit"], "acknowledge_sensitive": True})
    assert r.status_code == 400


def test_delete_device(c):
    _scan(c, nmap_xml([("192.168.10.1", "00:11:22:33:44:01", None)]))
    dev = c.get("/api/devices").json()["items"][0]["id"]
    assert c.post(f"/api/devices/{dev}/delete", json={"confirm_device_id": dev + 1}).status_code == 400
    assert c.post(f"/api/devices/{dev}/delete", json={"confirm_device_id": dev}).status_code == 200
    assert c.get("/api/devices").json()["total"] == 0
    with _db(c) as s:
        assert s.scalar(select(func.count(DeviceObservation.id))) == 0


def test_erase_inventory_keeps_scopes_and_audit(c):
    _scan(c, nmap_xml([("192.168.10.1", "00:11:22:33:44:01", None)]))
    assert c.post("/api/data/erase", json={"confirm": "erase"}).status_code == 400
    r = c.post("/api/data/erase", json={"confirm": "ERASE INVENTORY"})
    assert r.status_code == 200 and r.json()["deleted"]["devices"] == 1
    assert c.get("/api/devices").json()["total"] == 0 and c.get("/api/scans").json()["total"] == 0
    assert len(c.get("/api/scopes").json()) == 1
    assert c.get("/api/audit", params={"action": "data.erase"}).json()["total"] == 1


# ------------------------------------------------------------------ merge


def test_merge_ip_only_into_mac_device(c):
    _scan(c, nmap_xml([("192.168.10.1", None, None)]))  # ip-only placeholder
    _scan(c, nmap_xml([("192.168.10.1", "00:11:22:33:44:01", None)]))
    devs = {d["identity_basis"]: d["id"] for d in c.get("/api/devices").json()["items"]}
    # Merge the MAC device INTO the placeholder: the result must keep the MAC identity.
    r = c.post(f"/api/devices/{devs['mac']}/merge", json={"into_device_id": devs["ip_only"]})
    assert r.status_code == 200
    d = c.get(f"/api/devices/{devs['ip_only']}").json()
    assert d["identity_basis"] == "mac" and d["mac"] == "00:11:22:33:44:01"
    assert len(d["observations"]) == 2 and d["changes"][0]["change_type"] == "merged"
    # A later scan must find the merged device, not create a duplicate.
    _scan(c, nmap_xml([("192.168.10.1", "00:11:22:33:44:01", None)]))
    assert c.get("/api/devices").json()["total"] == 1


def test_merge_refuses_different_macs_and_same_device(c):
    _scan(c, nmap_xml([("192.168.10.1", "00:11:22:33:44:01", None), ("192.168.10.2", "00:11:22:33:44:02", None)]))
    a, b = [d["id"] for d in c.get("/api/devices").json()["items"]]
    r = c.post(f"/api/devices/{a}/merge", json={"into_device_id": b})
    assert r.status_code == 400 and r.json()["error"]["code"] == "mac_conflict"
    assert c.post(f"/api/devices/{a}/merge", json={"into_device_id": a}).status_code == 400
    assert c.post(f"/api/devices/{a}/merge", json={"into_device_id": 999}).status_code == 404


def test_merge_moves_edges_and_combines_twins(c):
    _scan(c, nmap_xml([("192.168.10.1", "00:11:22:33:44:01", None), ("192.168.10.2", None, None), ("192.168.10.3", None, None)]))
    ids = {d["last_ip"]: d["id"] for d in c.get("/api/devices").json()["items"]}
    sw, p1, p2 = ids["192.168.10.1"], ids["192.168.10.2"], ids["192.168.10.3"]
    now = datetime.now(UTC)
    with _db(c) as s:
        add_evidence(s, sw, p1, "physical_link", "lldp", now)
        add_evidence(s, sw, p2, "physical_link", "lldp", now)
        add_evidence(s, p1, p2, "logical", "manual", now)
        s.commit()
    assert c.post(f"/api/devices/{p2}/merge", json={"into_device_id": p1}).status_code == 200
    edges = c.get("/api/topology").json()["edges"]
    assert len(edges) == 1 and edges[0]["supporting_evidence"] == 2


# ------------------------------------------------------------------ manual evidence, audit filters


def test_manual_evidence_is_never_verified(c):
    _scan(c, nmap_xml([("192.168.10.1", "00:11:22:33:44:01", None), ("192.168.10.2", "00:11:22:33:44:02", None)]))
    a, b = [d["id"] for d in c.get("/api/devices").json()["items"]]
    body = {"source_device_id": a, "target_device_id": b, "relationship_type": "physical_link", "note": "Cabling sheet row 14"}
    r = c.post("/api/topology/evidence", json=body)
    assert r.status_code == 201
    e = r.json()
    assert e["verification_state"] == "unverified" and e["evidence_source"] == "manual"
    assert e["evidence"][0]["details"]["note"] == "Cabling sheet row 14"
    r = c.post("/api/topology/evidence", json={**body, "supports": False, "note": "Cable moved"})
    assert r.json()["verification_state"] == "contradicted"
    assert c.post("/api/topology/evidence", json={**body, "target_device_id": a}).status_code == 400
    assert c.post("/api/topology/evidence", json={**body, "evidence_source": "lldp"}).status_code == 422
    assert c.get("/api/audit", params={"action": "topology."}).json()["total"] == 2


def test_audit_filters(c):
    c.post("/api/scans/preview", json={"target": "10.1.1.0/24"})  # denied
    denied = c.get("/api/audit", params={"outcome": "denied"}).json()
    assert denied["total"] >= 1 and all(e["outcome"] == "denied" for e in denied["items"])
    assert c.get("/api/audit", params={"action": "scope."}).json()["items"][0]["action"] == "scope.approve"
    assert c.get("/api/audit", params={"action": "x%' OR 1=1"}).status_code == 422
