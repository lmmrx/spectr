"""One-click Discover devices: scans the directly attached network without a manual approval step."""

from spectr.api import routes_scans
from conftest import FAKE_IFACES, FakeExecutor
from spectr.discovery.interfaces import InterfaceInfo


def _wait(c):
    assert c.app.state.scan_manager.wait(15)


def test_discover_auto_approves_attached_network_and_scans(client, fake_executor):
    r = client.post("/api/scans/discover", json={})
    assert r.status_code == 202, r.text
    job = r.json()
    assert job["target_cidr"] == "192.168.10.0/24" and job["interface_name"] == "Ethernet"
    _wait(client)
    assert client.get(f"/api/scans/{job['id']}").json()["status"] == "completed"
    assert client.get("/api/devices").json()["total"] == 4
    assert fake_executor.calls[0][0] == "-sn"  # host discovery only, no port scan

    scopes = client.get("/api/scopes").json()
    assert [s["cidr"] for s in scopes] == ["192.168.10.0/24"] and "automatically" in scopes[0]["notes"]
    actions = [e["action"] for e in client.get("/api/audit").json()["items"]]
    assert "scope.auto_local" in actions and "scan.start" in actions

    # A second run reuses the scope instead of adding another.
    assert client.post("/api/scans/discover", json={}).status_code == 202
    _wait(client)
    assert len(client.get("/api/scopes").json()) == 1


def test_manual_ranges_still_need_approval(client):
    client.post("/api/scans/discover", json={})
    _wait(client)
    r = client.post("/api/scans/preview", json={"target": "10.20.0.0/24"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "not_approved"


def test_discover_without_a_private_network(client, monkeypatch):
    public = InterfaceInfo(name="WAN", is_up=True, address="203.0.113.5", netmask="255.255.255.0",
                           network="203.0.113.0/24", address_count=256, proposed_target=None)
    monkeypatch.setattr(routes_scans, "detect_interfaces", lambda _m: [public])
    r = client.post("/api/scans/discover", json={})
    assert r.status_code == 400 and r.json()["error"]["code"] == "no_local_network"


def test_discover_picks_requested_interface(client, monkeypatch):
    second = InterfaceInfo(name="Lab", is_up=True, address="10.5.0.9", netmask="255.255.255.0",
                           network="10.5.0.0/24", address_count=256, proposed_target="10.5.0.0/24")
    monkeypatch.setattr(routes_scans, "detect_interfaces", lambda _m: [*FAKE_IFACES, second])
    r = client.post("/api/scans/discover", json={"interface": "Lab|10.5.0.9"})
    assert r.status_code == 202 and r.json()["target_cidr"] == "10.5.0.0/24"
    _wait(client)
    assert client.post("/api/scans/discover", json={"interface": "Nope|1.2.3.4"}).status_code == 400


def test_discover_respects_one_scan_at_a_time(make_client):
    ex = FakeExecutor(block=True)
    c = make_client(ex)
    job = c.post("/api/scans/discover", json={}).json()
    ex.started.wait(5)
    r = c.post("/api/scans/discover", json={})
    assert r.status_code == 409 and r.json()["error"]["code"] == "scan_busy"
    c.post(f"/api/scans/{job['id']}/cancel", json={})
    _wait(c)
