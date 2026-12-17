import pytest
from conftest import BASE_URL, FakeExecutor, approve, preview, start_scan

from spectr.api.security import SECURITY_HEADERS


def _wait(client):
    assert client.app.state.scan_manager.wait(15)


# ------------------------------------------------------------------ access control


def test_health_is_public(make_client):
    c = make_client(authed=False)
    assert c.get("/api/health").json() == {"status": "ok"}


@pytest.mark.parametrize("path", ["/api/devices", "/api/scans", "/api/scopes", "/api/audit", "/api/interfaces", "/api/system/status"])
def test_protected_routes_need_session(make_client, path):
    c = make_client(authed=False)
    r = c.get(path)
    assert r.status_code == 401 and r.json()["error"]["code"] == "no_session"


def test_mutation_needs_csrf(client):
    del client.headers["X-CSRF-Token"]
    r = client.post("/api/scopes", json={"cidr": "192.168.10.0/24", "confirm_cidr": "192.168.10.0/24", "label": "x"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "csrf_failed"
    client.headers["X-CSRF-Token"] = "wrong"
    assert client.post("/api/scopes", json={}).status_code == 403


def test_forged_session_cookie_rejected(make_client):
    c = make_client(authed=False)
    c.cookies.set("spectr_session", "forged")
    assert c.get("/api/devices").status_code == 401


def test_foreign_origin_rejected(client):
    r = client.get("/api/devices", headers={"Origin": "https://evil.example"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "origin_rejected"
    assert client.get("/api/devices", headers={"Origin": "http://127.0.0.1:8765"}).status_code == 200


def test_foreign_host_rejected_dns_rebinding(client):
    assert client.get("/api/health", headers={"Host": "attacker.example"}).status_code == 400


def test_cors_does_not_allow_foreign_origin(client):
    r = client.options(
        "/api/scopes",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"},
    )
    assert r.headers.get("access-control-allow-origin") != "https://evil.example"


def test_security_headers_and_no_store(client):
    r = client.get("/api/devices")
    for k in SECURITY_HEADERS:
        assert k in r.headers
    assert r.headers["cache-control"] == "no-store"


def test_body_size_limit(client):
    r = client.post("/api/scopes", content=b"x" * (70 * 1024), headers={"Content-Type": "application/json"})
    assert r.status_code == 413


def test_rate_limit(settings, make_client):
    settings.mutation_rate_per_minute = 3
    c = make_client()
    codes = [c.post("/api/scans/preview", json={"target": "192.168.10.0/24"}).status_code for _ in range(5)]
    assert codes[-1] == 429


def test_docs_disabled_and_no_stack_traces(client):
    assert client.get("/docs").status_code == 404
    r = client.post("/api/scopes", content=b"{not json", headers={"Content-Type": "application/json"})
    assert r.status_code == 422 and "Traceback" not in r.text


def test_unhandled_error_is_generic(client, monkeypatch):
    import spectr.api.routes_inventory as inv

    def boom(*a, **k):
        raise RuntimeError("password=hunter2 internal detail")

    monkeypatch.setattr(inv, "identity_note", boom)
    approve(client)
    start_scan(client)
    _wait(client)
    device_id = client.get("/api/devices").json()["items"][0]["id"]
    from fastapi.testclient import TestClient

    tc = TestClient(client.app, base_url=BASE_URL, raise_server_exceptions=False)
    tc.cookies = client.cookies
    r = tc.get(f"/api/devices/{device_id}")
    assert r.status_code == 500
    assert "hunter2" not in r.text and "Traceback" not in r.text and r.json()["error"]["code"] == "internal_error"


# ------------------------------------------------------------------ scope + scan flow


def test_full_scan_flow(client, fake_executor):
    scope = approve(client)
    assert scope["address_count"] == 256

    p = preview(client)
    assert p.status_code == 200
    body = p.json()
    assert body["target"] == "192.168.10.0/24" and body["address_count"] == 256
    assert body["interface_name"] == "Ethernet" and body["local_address"] == "192.168.10.50"
    assert body["nmap_command"][0] == "nmap" and body["nmap_command"][-1] == "192.168.10.0/24"
    assert body["scope"]["cidr"] == "192.168.10.0/24"
    assert any("MAC" in w for w in body["warnings"])

    r = client.post("/api/scans", json={"preview_token": body["preview_token"], "confirmed_target": "192.168.10.0/24", "operator_label": "Night IT"})
    assert r.status_code == 202, r.text
    job = r.json()
    assert "Night IT" in job["initiated_by"]
    _wait(client)

    job = client.get(f"/api/scans/{job['id']}").json()
    assert job["status"] == "completed" and job["results_complete"] and job["hosts_seen"] == 4
    assert fake_executor.calls[0] == body["nmap_command"][1:]

    devices = client.get("/api/devices").json()
    assert devices["total"] == 4
    ip_only = next(d for d in devices["items"] if d["last_ip"] == "192.168.10.77")
    detail = client.get(f"/api/devices/{ip_only['id']}").json()
    assert detail["identity_basis"] == "ip_only" and "unconfirmed" in detail["identity_note"]
    assert detail["observations"][0]["scan_job_id"] == job["id"]
    assert "does not mean it is offline" in detail["why_listed"]

    assert client.get("/api/devices", params={"q": "core-sw1"}).json()["total"] == 1

    actions = [(e["action"], e["outcome"]) for e in client.get("/api/audit").json()["items"]]
    assert ("scope.approve", "success") in actions and ("scan.start", "success") in actions and ("scan.finished", "success") in actions


def test_preview_unapproved_is_denied_and_audited(client):
    r = preview(client)
    assert r.status_code == 400 and r.json()["error"]["code"] == "not_approved"
    audit = client.get("/api/audit").json()["items"]
    assert audit[0]["action"] == "scan.preview" and audit[0]["outcome"] == "denied"


def test_preview_wider_than_scope_denied(client):
    approve(client)
    assert preview(client, "192.168.10.0/23").json()["error"]["code"] == "not_approved"


def test_approve_scope_confirmation_mismatch(client):
    r = client.post("/api/scopes", json={"cidr": "192.168.10.0/24", "confirm_cidr": "192.168.10.0/23", "label": "x"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "confirmation_mismatch"
    assert client.get("/api/scopes").json() == []


def test_approve_duplicate_and_revoke(client):
    s = approve(client)
    r = client.post("/api/scopes", json={"cidr": s["cidr"], "confirm_cidr": s["cidr"], "label": "again"})
    assert r.status_code == 409
    r = client.post(f"/api/scopes/{s['id']}/revoke", json={})
    assert r.status_code == 200 and r.json()["scope_status"] == "revoked"
    assert client.post("/api/scopes/999/revoke", json={}).status_code == 404
    assert preview(client).json()["error"]["code"] == "not_approved"


def test_start_requires_typed_confirmation(client):
    approve(client)
    token = preview(client).json()["preview_token"]
    r = client.post("/api/scans", json={"preview_token": token, "confirmed_target": "192.168.10.0/25"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "confirmation_mismatch"
    assert client.get("/api/scans").json()["total"] == 0


def test_start_rechecks_scope_after_preview(client):
    s = approve(client)
    token = preview(client).json()["preview_token"]
    client.post(f"/api/scopes/{s['id']}/revoke", json={})
    r = client.post("/api/scans", json={"preview_token": token, "confirmed_target": "192.168.10.0/24"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "not_approved"


def test_preview_token_cannot_be_reused(client):
    approve(client)
    token = preview(client).json()["preview_token"]
    body = {"preview_token": token, "confirmed_target": "192.168.10.0/24"}
    assert client.post("/api/scans", json=body).status_code == 202
    _wait(client)
    assert client.post("/api/scans", json=body).json()["error"]["code"] == "preview_used"


def test_extra_fields_rejected(client):
    approve(client)
    r = client.post("/api/scans/preview", json={"target": "192.168.10.0/24", "nmap_args": ["--script", "x"]})
    assert r.status_code == 422


def test_service_scan_disabled(client):
    approve(client)
    r = preview(client, scan_type="service_light")
    assert r.status_code == 400 and r.json()["error"]["code"] == "service_scan_disabled"


def test_busy_and_cancel(make_client):
    ex = FakeExecutor(block=True)
    c = make_client(ex)
    approve(c)
    job = start_scan(c).json()
    ex.started.wait(5)
    r = start_scan(c)
    assert r.status_code == 409 and r.json()["error"]["code"] == "scan_busy"
    assert c.post(f"/api/scans/{job['id']}/cancel", json={}).status_code == 200
    _wait(c)
    assert c.get(f"/api/scans/{job['id']}").json()["status"] == "cancelled"
    assert c.post(f"/api/scans/{job['id']}/cancel", json={}).status_code == 409
    assert c.post("/api/scans/999/cancel", json={}).status_code == 404


def test_system_status(client, monkeypatch):
    import spectr.api.routes_system as rs

    monkeypatch.setattr(rs, "find_nmap", lambda s: None)
    body = client.get("/api/system/status").json()
    assert body["bind_host"] == "127.0.0.1" and body["remote_access"] is False
    assert body["scheduled_scanning"] is False and body["nmap"]["found"] is False
    assert "never a complete list" in body["visibility_notice"]


def test_no_scan_on_startup(client, fake_executor):
    assert fake_executor.calls == []
    assert client.get("/api/scans").json()["total"] == 0


def test_interfaces_listed(client):
    items = client.get("/api/interfaces").json()
    assert items[0]["proposed_target"] == "192.168.10.0/24"
