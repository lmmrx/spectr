"""Phase 4: read-only integrations, tested only with mocked controller/SNMP responses."""

import json
import logging
import ssl
import sys

import pytest
from conftest import approve

from spectr.integrations.catalyst import CatalystAdapter
from spectr.integrations.http import HttpError, RawResponse, ReadOnlyHttpClient
from spectr.integrations.secrets import SecretStore
from spectr.integrations.snmp import CDP_CACHE, IF_DESCR, LLDP_LOC_PORT_TABLE, LLDP_REM, parse_neighbors
from datetime import UTC

API_KEY = "fake-meraki-key-0123456789abcdef"
BASE = "https://api.meraki.com/api/v1"


def jr(data, status=200, headers=None):
    h = {"content-type": "application/json"}
    h.update(headers or {})
    return RawResponse(status, h, json.dumps(data).encode())


class FakeTransport:
    """URL-prefix router standing in for the network. Records every request."""

    def __init__(self, routes=None):
        self.routes = routes or {}
        self.calls: list[tuple[str, dict]] = []

    def __call__(self, url, headers, timeout, ctx, max_bytes):
        assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
        self.calls.append((url, headers))
        for prefix in sorted(self.routes, key=len, reverse=True):
            if url.startswith(prefix):
                r = self.routes[prefix]
                return r(url) if callable(r) else r
        return jr({"errors": ["not found"]}, 404)


# ------------------------------------------------------------------ HTTP client


def test_client_is_get_only_and_https_only():
    public = {n for n in dir(ReadOnlyHttpClient) if not n.startswith("_")}
    assert public == {"get", "get_paged"}
    for bad in ("http://api.meraki.com/api/v1", "https://user:pw@api.meraki.com/api/v1", "https:///x", "https://x/?a=1"):
        with pytest.raises(HttpError):
            ReadOnlyHttpClient(bad, {})


def test_redirect_to_foreign_host_blocked_and_auth_not_leaked():
    t = FakeTransport({BASE + "/organizations/1": RawResponse(302, {"location": "https://evil.example/steal"}, b"")})
    c = ReadOnlyHttpClient(BASE, {"Authorization": "Bearer x"}, allowed_hosts={".meraki.com"}, transport=t)
    with pytest.raises(HttpError) as e:
        c.get("/organizations/1")
    assert e.value.code == "redirect_blocked"
    assert all("evil.example" not in url for url, _ in t.calls)


def test_redirect_within_allowed_hosts_followed():
    t = FakeTransport({
        BASE + "/organizations/1": RawResponse(308, {"location": "https://n123.meraki.com/api/v1/organizations/1"}, b""),
        "https://n123.meraki.com/api/v1/organizations/1": jr({"name": "Hotel"}),
    })
    c = ReadOnlyHttpClient(BASE, {}, allowed_hosts={".meraki.com"}, transport=t)
    assert c.get("/organizations/1")[0] == {"name": "Hotel"}


def test_429_retry_then_success_and_errors():
    seq = iter([jr({}, 429, {"retry-after": "2"}), jr([1, 2])])
    slept = []
    c = ReadOnlyHttpClient(BASE, {}, transport=FakeTransport({BASE: lambda u: next(seq)}), sleep=slept.append, rate_per_second=1000)
    assert c.get("/x")[0] == [1, 2] and 2.0 in slept
    for resp, code in (
        (jr({}, 401), "auth_failed"), (jr({}, 404), "not_found"), (jr({}, 500), "http_error"),
        (RawResponse(200, {"content-type": "text/html"}, b"<html>"), "not_json"),
        (RawResponse(200, {"content-type": "application/json"}, b"{bad"), "bad_json"),
        (RawResponse(200, {"content-type": "application/json"}, b"[" + b"1," * 100 + b"1]"), "too_large"),
    ):
        c = ReadOnlyHttpClient(BASE, {}, transport=FakeTransport({BASE: resp}), max_bytes=50, sleep=lambda s: None)
        with pytest.raises(HttpError) as e:
            c.get("/x")
        assert e.value.code == code


def test_pagination_follows_link_header_with_cap():
    t = FakeTransport({
        BASE + "/items?p=2": jr([3], headers={"link": f'<{BASE}/items?p=3>; rel=next'}),
        BASE + "/items?p=3": jr([4]),
        BASE + "/items": jr([1, 2], headers={"link": f'<{BASE}/items?p=2>; rel=next'}),
    })
    c = ReadOnlyHttpClient(BASE, {}, transport=t, rate_per_second=1000)
    assert c.get_paged("/items") == [1, 2, 3, 4]
    assert c.get_paged("/items", max_pages=2) == [1, 2, 3]


def test_path_traversal_rejected():
    c = ReadOnlyHttpClient(BASE, {}, transport=FakeTransport())
    with pytest.raises(HttpError):
        c.get("/../../admin")


# ------------------------------------------------------------------ secret store


def test_secret_store_roundtrip_and_no_plaintext(tmp_path):
    store = SecretStore(tmp_path)
    store.set("abc", {"api_key": API_KEY})
    assert store.get("abc") == {"api_key": API_KEY}
    raw = (tmp_path / "secrets" / "integrations.json").read_text()
    assert API_KEY not in raw
    if sys.platform == "win32":
        assert json.loads(raw)["abc"]["protection"] == "windows-dpapi"
    info = store.info("abc")
    assert info["credential_set"] and API_KEY not in json.dumps(info)
    assert store.delete("abc") and store.get("abc") is None and not store.info("abc")["credential_set"]


# ------------------------------------------------------------------ Meraki via API


ORG = "123456"
DEVICES = [
    {"name": "Core switch", "serial": "Q2SW-AAAA-0001", "mac": "e0:55:3d:00:00:01", "model": "MS250-48", "lanIp": "192.168.10.2",
     "networkId": "N_1", "productType": "switch"},
    {"name": "AP-201", "serial": "Q2AP-AAAA-0002", "mac": "e0:55:3d:00:00:02", "model": "MR46", "lanIp": "192.168.10.20",
     "networkId": "N_1", "productType": "wireless"},
    {"name": "Other site AP", "serial": "Q2AP-AAAA-0003", "mac": "e0:55:3d:00:00:03", "model": "MR46", "lanIp": "10.200.0.5",
     "networkId": "N_2", "productType": "wireless"},
    {"name": "<script>x</script>", "serial": "Q2AP-AAAA-0004", "mac": None, "lanIp": "192.168.10.21", "productType": "wireless"},
]
LLDP = {"sourceMac": "e0:55:3d:00:00:01", "ports": {"5": {"lldp": {"systemName": "AP-201", "portId": "eth0",
        "chassisId": "e0:55:3d:00:00:02", "sourcePort": "5"}}}}


def meraki_routes(clients=None):
    return {
        f"{BASE}/organizations/{ORG}/devices": jr(DEVICES),
        f"{BASE}/organizations/{ORG}": jr({"id": ORG, "name": "Hotel Group"}),
        f"{BASE}/devices/Q2SW-AAAA-0001/lldpCdp": jr(LLDP),
        f"{BASE}/devices/Q2AP-AAAA-0002/lldpCdp": jr({"sourceMac": "e0:55:3d:00:00:02", "ports": {}}),
        f"{BASE}/devices/Q2AP-AAAA-0003/lldpCdp": jr({}),
        f"{BASE}/networks/N_1/clients": jr(clients or []),
        f"{BASE}/networks/N_2/clients": jr([]),
    }


@pytest.fixture
def mk(make_client):
    t = FakeTransport(meraki_routes())
    c = make_client(integration_transport=t)
    c._t = t
    approve(c)
    return c


def _create_meraki(c, **opts):
    body = {"kind": "meraki", "name": "Hotel Meraki", "endpoint": BASE, "api_version": "v1",
            "options": {"organization_id": ORG, **opts}}
    r = c.post("/api/integrations", json=body)
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _ready(c, iid):
    c.post(f"/api/integrations/{iid}/credentials", json={"values": {"api_key": API_KEY}})
    assert c.post(f"/api/integrations/{iid}/test", json={}).json()["last_test"]["ok"]
    r = c.post(f"/api/integrations/{iid}/enable", json={"read_only_confirmed": True})
    assert r.status_code == 200 and r.json()["enabled"], r.text


@pytest.mark.parametrize(
    "endpoint",
    ["http://api.meraki.com/api/v1", "https://evil.example/api/v1", "https://api.meraki.com/api/v0", "https://k:s@api.meraki.com/api/v1"],
)
def test_meraki_endpoint_validation(mk, endpoint):
    r = mk.post("/api/integrations", json={"kind": "meraki", "name": "m", "endpoint": endpoint, "api_version": "v1",
                                           "options": {"organization_id": ORG}})
    assert r.status_code == 400


def test_requires_options_and_known_version(mk):
    r = mk.post("/api/integrations", json={"kind": "meraki", "name": "m", "endpoint": BASE, "api_version": "v1", "options": {}})
    assert r.json()["error"]["code"] == "missing_option"
    r = mk.post("/api/integrations", json={"kind": "meraki", "name": "m", "endpoint": BASE, "api_version": "v2",
                                           "options": {"organization_id": ORG}})
    assert r.json()["error"]["code"] == "bad_version"
    assert mk.post("/api/integrations", json={"kind": "fortinet", "name": "x", "endpoint": BASE, "api_version": "v1"}).status_code == 400


def test_enable_rules_fail_closed(mk):
    iid = _create_meraki(mk)
    item = mk.get("/api/integrations").json()["items"][0]
    assert not item["enabled"] and not item["credential_set"]
    r = mk.post(f"/api/integrations/{iid}/enable", json={"read_only_confirmed": True})
    assert r.status_code == 400 and "credentials" in r.json()["error"]["message"]
    r = mk.post(f"/api/integrations/{iid}/test", json={})
    assert r.status_code == 400 and r.json()["error"]["code"] == "no_credentials"
    mk.post(f"/api/integrations/{iid}/credentials", json={"values": {"api_key": API_KEY}})
    mk.post(f"/api/integrations/{iid}/test", json={})
    r = mk.post(f"/api/integrations/{iid}/enable", json={"read_only_confirmed": False})
    assert r.status_code == 400 and "read-only" in r.json()["error"]["message"]
    assert mk.post(f"/api/integrations/{iid}/collect", json={}).json()["error"]["code"] == "not_enabled"
    assert mk.post(f"/api/integrations/{iid}/enable", json={"read_only_confirmed": True}).json()["enabled"]


def test_secret_never_returned_logged_or_audited(mk, caplog):
    caplog.set_level(logging.DEBUG)
    iid = _create_meraki(mk)
    _ready(mk, iid)
    mk.post(f"/api/integrations/{iid}/collect", json={})
    everything = json.dumps(mk.get("/api/integrations").json()) + json.dumps(mk.get("/api/audit").json()) + caplog.text
    assert API_KEY not in everything
    item = mk.get("/api/integrations").json()["items"][0]
    assert item["credential_set"] and item["credential_fields"] == ["api_key"]
    # The key was sent to the API, as a Bearer header, and only to Meraki hosts.
    assert all(h["Authorization"] == f"Bearer {API_KEY}" for _, h in mk._t.calls)
    assert all(u.startswith("https://api.meraki.com/") for u, _ in mk._t.calls)


def test_meraki_collect_imports_in_scope_infra_and_lldp_links(mk):
    iid = _create_meraki(mk)
    _ready(mk, iid)
    r = mk.post(f"/api/integrations/{iid}/collect", json={}).json()
    s = r["last_collect"]["summary"]
    assert s["infrastructure"] == 2 and s["skipped_outside_scope"] == 1 and s["skipped_no_mac"] == 1
    assert s["links"] == 1 and s["clients"] == 0
    devices = {d["display_name"]: d for d in mk.get("/api/devices").json()["items"]}
    assert set(devices) == {"Core switch", "AP-201"}
    assert devices["AP-201"]["device_class"] == "access_point" and devices["AP-201"]["class_confidence"] == 0.95
    assert devices["Core switch"]["device_class"] == "switch"
    edges = mk.get("/api/topology").json()["edges"]
    assert len(edges) == 1 and edges[0]["verification_state"] == "verified" and edges[0]["evidence_source"] == "lldp"
    detail = mk.get(f"/api/topology/edges/{edges[0]['id']}").json()
    assert detail["evidence"][0]["details"]["local_port"] == "5"


def test_meraki_clients_and_contradiction(mk):
    iid = _create_meraki(mk, include_clients=True)
    mk.post(f"/api/integrations/{iid}/credentials", json={"values": {"api_key": API_KEY}})
    mk._t.routes[f"{BASE}/networks/N_1/clients"] = jr([
        {"mac": "da:a1:19:00:00:09", "ip": "192.168.10.99", "description": "guest-phone", "recentDeviceSerial": "Q2AP-AAAA-0002",
         "ssid": "Staff", "status": "Online"},
        {"mac": "da:a1:19:00:00:10", "ip": "192.168.10.98", "recentDeviceSerial": "Q2AP-AAAA-0002", "status": "Offline"},
    ])
    mk.post(f"/api/integrations/{iid}/test", json={})
    mk.post(f"/api/integrations/{iid}/enable", json={"read_only_confirmed": True})
    s = mk.post(f"/api/integrations/{iid}/collect", json={}).json()["last_collect"]["summary"]
    assert s["clients"] == 1 and s["associations"] == 1
    states = {e["relationship_type"]: e["verification_state"] for e in mk.get("/api/topology").json()["edges"]}
    assert states["wireless_association"] == "verified"

    # The client roams to a different AP: the old association must become contradicted.
    mk._t.routes[f"{BASE}/organizations/{ORG}/devices"] = jr(DEVICES + [
        {"name": "AP-301", "serial": "Q2AP-AAAA-0005", "mac": "e0:55:3d:00:00:05", "lanIp": "192.168.10.30", "productType": "wireless"}])
    mk._t.routes[f"{BASE}/devices/Q2AP-AAAA-0005/lldpCdp"] = jr({})
    mk._t.routes[f"{BASE}/networks/N_1/clients"] = jr([
        {"mac": "da:a1:19:00:00:09", "ip": "192.168.10.99", "recentDeviceSerial": "Q2AP-AAAA-0005", "status": "Online"}])
    s = mk.post(f"/api/integrations/{iid}/collect", json={}).json()["last_collect"]["summary"]
    assert s["contradictions"] == 1
    assoc = [e for e in mk.get("/api/topology").json()["edges"] if e["relationship_type"] == "wireless_association"]
    assert sorted(e["verification_state"] for e in assoc) == ["contradicted", "verified"]


def test_rotation_and_endpoint_change_disable(mk):
    iid = _create_meraki(mk)
    _ready(mk, iid)
    r = mk.post(f"/api/integrations/{iid}/credentials", json={"values": {"api_key": "new-key-abcdef123456"}}).json()
    assert not r["enabled"] and r["verified_at"] is None
    _ready(mk, iid)
    r = mk.post(f"/api/integrations/{iid}", json={"name": "x", "endpoint": "https://api.meraki.ca/api/v1", "api_version": "v1",
                                                   "options": {"organization_id": ORG}}).json()
    assert not r["enabled"]
    assert mk.post(f"/api/integrations/{iid}/credentials", json={"values": {"bogus": "1"}}).status_code == 400
    r = mk.post(f"/api/integrations/{iid}/credentials/delete", json={}).json()
    assert not r["credential_set"]
    assert mk.post(f"/api/integrations/{iid}/delete", json={}).status_code == 200
    assert mk.get("/api/integrations").json()["items"] == []


def test_failed_test_keeps_disabled(mk):
    iid = _create_meraki(mk)
    mk.post(f"/api/integrations/{iid}/credentials", json={"values": {"api_key": API_KEY}})
    mk._t.routes[f"{BASE}/organizations/{ORG}"] = jr({"errors": ["Invalid API key"]}, 401)
    r = mk.post(f"/api/integrations/{iid}/test", json={}).json()
    assert r["last_test"]["ok"] is False and "credentials" in r["last_test"]["message"] and r["verified_at"] is None
    assert not r["can_enable"]


def test_tls_failure_fails_closed(make_client):
    def broken(url, headers, timeout, ctx, max_bytes):
        raise HttpError("tls_failed", "The TLS certificate could not be verified.")

    c = make_client(integration_transport=broken)
    approve(c)
    iid = _create_meraki(c)
    c.post(f"/api/integrations/{iid}/credentials", json={"values": {"api_key": API_KEY}})
    r = c.post(f"/api/integrations/{iid}/test", json={}).json()
    assert r["last_test"]["ok"] is False and "TLS" in r["last_test"]["message"]


# ------------------------------------------------------------------ Catalyst 9800


def test_catalyst_parsing_with_mocked_restconf():
    wlc = "https://192.168.10.5"
    t = FakeTransport({
        wlc + "/restconf/data/Cisco-IOS-XE-wireless-access-point-oper:access-point-oper-data/capwap-data": jr(
            {"Cisco-IOS-XE-wireless-access-point-oper:capwap-data": [
                {"wtp-mac": "aa:bb:cc:00:00:01", "name": "AP-101", "ip-addr": "192.168.10.40",
                 "device-detail": {"static-info": {"board-data": {"wtp-enet-mac": "00:3a:9a:00:00:01"}, "ap-models": {"model": "C9120AXI"}}}}]}),
        wlc + "/restconf/data/Cisco-IOS-XE-wireless-client-oper:client-oper-data/common-oper-data": jr(
            {"Cisco-IOS-XE-wireless-client-oper:common-oper-data": [
                {"client-mac": "da:a1:19:00:00:07", "ap-name": "AP-101", "co-state": "client-status-run"}]}),
        wlc + "/restconf/data/Cisco-IOS-XE-wireless-client-oper:client-oper-data/dot11-oper-data": jr(
            {"Cisco-IOS-XE-wireless-client-oper:dot11-oper-data": [{"ms-mac-address": "da:a1:19:00:00:07", "vap-ssid": "Staff"}]}),
        wlc + "/restconf/data/Cisco-IOS-XE-wireless-client-oper:client-oper-data/sisf-db-mac": jr(
            {"Cisco-IOS-XE-wireless-client-oper:sisf-db-mac": [
                {"mac-addr": "da:a1:19:00:00:07", "ipv4-binding": {"ip-key": {"ip-addr": "192.168.10.77"}}}]}),
    })
    a = CatalystAdapter(wlc, {"include_clients": True}, {"username": "ro", "password": "pw"}, transport=t)
    assert "1 access point" in a.test()
    r = a.collect()
    assert r.infrastructure[0].mac == "00:3A:9A:00:00:01" and r.infrastructure[0].model == "C9120AXI"
    assert (r.clients[0].ip, r.clients[0].ap_ref, r.clients[0].ssid, r.clients[0].connected) == ("192.168.10.77", "AP-101", "Staff", True)
    assert t.calls[0][1]["Authorization"].startswith("Basic ") and t.calls[0][1]["Accept"] == "application/yang-data+json"


def test_catalyst_endpoint_rules(mk):
    body = {"kind": "catalyst9800", "name": "WLC", "api_version": "IOS-XE 17.x RESTCONF", "options": {}}
    assert mk.post("/api/integrations", json={**body, "endpoint": "https://8.8.8.8"}).status_code == 400
    assert mk.post("/api/integrations", json={**body, "endpoint": "https://192.168.10.5/restconf"}).status_code == 400
    assert mk.post("/api/integrations", json={**body, "endpoint": "https://wlc.hotel.local"}).status_code == 201


# ------------------------------------------------------------------ SNMP LLDP/CDP


class FakeSnmp:
    def __init__(self, gets=None, walks=None):
        self.gets = gets or {}
        self.walks = walks or {}
        self.ops: list[tuple[str, str]] = []

    def get(self, oid):
        self.ops.append(("get", oid))
        return self.gets.get(oid)

    def walk(self, oid):
        self.ops.append(("walk", oid))
        return self.walks.get(oid, [])


def switch_snmp():
    return FakeSnmp(
        gets={"1.3.6.1.2.1.1.5.0": b"floor2-sw", "1.0.8802.1.1.2.1.3.1.0": 4, "1.0.8802.1.1.2.1.3.2.0": bytes.fromhex("e0553d000001")},
        walks={
            LLDP_LOC_PORT_TABLE: [(f"{LLDP_LOC_PORT_TABLE}.3.7", b"Gi1/0/7")],
            LLDP_REM: [
                (f"{LLDP_REM}.4.0.7.1", 4), (f"{LLDP_REM}.5.0.7.1", bytes.fromhex("e0553d000002")),
                (f"{LLDP_REM}.7.0.7.1", b"eth0"), (f"{LLDP_REM}.9.0.7.1", b"AP-201"),
            ],
            IF_DESCR: [(f"{IF_DESCR}.10101", b"GigabitEthernet1/0/1")],
            CDP_CACHE: [
                (f"{CDP_CACHE}.4.10101.1", bytes([192, 168, 10, 1])), (f"{CDP_CACHE}.6.10101.1", b"core-router"),
                (f"{CDP_CACHE}.7.10101.1", b"GigabitEthernet0/0/1"),
            ],
        },
    )


def test_snmp_parse_neighbors():
    fake = switch_snmp()
    neighbors, warnings = parse_neighbors(fake)
    assert not warnings
    lldp = next(n for n in neighbors if n.protocol == "lldp")
    assert (lldp.local_mac, lldp.local_port, lldp.remote_mac, lldp.remote_name, lldp.remote_port) == (
        "E0:55:3D:00:00:01", "Gi1/0/7", "E0:55:3D:00:00:02", "AP-201", "eth0")
    cdp = next(n for n in neighbors if n.protocol == "cdp")
    assert (cdp.local_port, cdp.remote_name, cdp.remote_ip) == ("GigabitEthernet1/0/1", "core-router", "192.168.10.1")
    assert {op for op, _ in fake.ops} <= {"get", "walk"}  # read-only operations only


def test_snmp_without_mac_chassis_warns():
    fake = switch_snmp()
    fake.gets["1.0.8802.1.1.2.1.3.1.0"] = 7  # local subtype: not a MAC
    neighbors, warnings = parse_neighbors(fake)
    assert warnings and all(n.local_mac is None for n in neighbors)


SNMP_V3 = {"username": "spectr-ro", "auth_key": "authkey-123456", "priv_key": "privkey-123456"}


@pytest.fixture
def sn(make_client):
    c = make_client(snmp_client_factory=lambda host, version, secrets: switch_snmp())
    approve(c)
    return c


def _create_snmp(c, endpoint="192.168.10.2", version="SNMPv3 (SHA-256/AES-128)"):
    r = c.post("/api/integrations", json={"kind": "snmp_lldp_cdp", "name": "Floor 2 switch", "endpoint": endpoint,
                                          "api_version": version, "options": {}})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def test_snmp_requires_scope_and_strong_v3_keys(sn):
    assert sn.post("/api/integrations", json={"kind": "snmp_lldp_cdp", "name": "x", "endpoint": "8.8.8.8",
                                              "api_version": "SNMPv3 (SHA-256/AES-128)"}).status_code == 400
    outside = _create_snmp(sn, endpoint="10.50.0.2")
    sn.post(f"/api/integrations/{outside}/credentials", json={"values": SNMP_V3})
    r = sn.post(f"/api/integrations/{outside}/test", json={})
    assert r.status_code == 400 and r.json()["error"]["code"] == "not_approved"

    iid = _create_snmp(sn)
    sn.post(f"/api/integrations/{iid}/credentials", json={"values": {**SNMP_V3, "auth_key": "short"}})
    assert sn.post(f"/api/integrations/{iid}/test", json={}).json()["last_test"]["ok"] is False
    sn.post(f"/api/integrations/{iid}/credentials", json={"values": SNMP_V3})
    t = sn.post(f"/api/integrations/{iid}/test", json={}).json()["last_test"]
    assert t["ok"] and "floor2-sw" in t["message"]


def test_snmp_collect_links_known_devices(sn):
    from datetime import datetime

    from spectr.db.models import Device

    now = datetime.now(UTC)
    with sn.app.state.session_factory() as s:
        for mac, ip, name in (("E0:55:3D:00:00:01", "192.168.10.2", "floor2-sw"), ("E0:55:3D:00:00:02", "192.168.10.20", "AP-201")):
            s.add(Device(identity_key=f"mac:{mac}", identity_basis="mac", mac=mac, last_ip=ip, display_name=name, first_seen=now, last_seen=now))
        s.commit()
    iid = _create_snmp(sn)
    sn.post(f"/api/integrations/{iid}/credentials", json={"values": SNMP_V3})
    sn.post(f"/api/integrations/{iid}/test", json={})
    sn.post(f"/api/integrations/{iid}/enable", json={"read_only_confirmed": True})
    s = sn.post(f"/api/integrations/{iid}/collect", json={}).json()["last_collect"]["summary"]
    assert s["links"] == 1 and s["unmatched_neighbors"] == 1  # CDP neighbour core-router is unknown: not invented
    e = sn.get("/api/topology").json()["edges"]
    assert len(e) == 1 and e[0]["evidence_source"] == "lldp" and e[0]["verification_state"] == "verified"


def test_integration_waits_for_gate(sn):
    iid = _create_snmp(sn)
    sn.post(f"/api/integrations/{iid}/credentials", json={"values": SNMP_V3})
    assert sn.app.state.gate.try_acquire("scan")
    r = sn.post(f"/api/integrations/{iid}/test", json={})
    assert r.status_code == 409 and r.json()["error"]["code"] == "busy"
    sn.app.state.gate.release("scan")


def test_kinds_described(mk):
    kinds = {k["kind"]: k for k in mk.get("/api/integrations").json()["kinds"]}
    assert set(kinds) == {"meraki", "catalyst9800", "snmp_lldp_cdp"}
    assert kinds["snmp_lldp_cdp"]["probes_hotel_network"] is True
    assert all(f["kind"] == "secret" for f in kinds["meraki"]["credential_fields"])
