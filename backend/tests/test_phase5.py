"""Phase 5: buildings/floors, estimated client floors, backup/restore, hardening."""

import sqlite3
from datetime import datetime, timedelta, UTC

import pytest
from conftest import approve
from sqlalchemy import func, select

from spectr import __main__ as entry
from spectr.db.models import Device, LocationAssignment
from spectr.discovery.sanitize import mac_is_randomized
from spectr.maintenance import backup as bk
from spectr.topology.service import add_evidence

NOW = datetime.now(UTC)


def _dev(s, mac, ip, cls, name):
    d = Device(identity_key=f"mac:{mac}", identity_basis="mac", mac=mac, last_ip=ip, device_class=cls,
               mac_randomized=mac_is_randomized(mac), display_name=name, first_seen=NOW, last_seen=NOW)
    s.add(d)
    s.flush()
    return d.id


@pytest.fixture
def site(client):
    approve(client)
    with client.app.state.session_factory() as s:
        ids = {
            "ap3": _dev(s, "00:3A:9A:00:00:03", "192.168.10.30", "network_equipment", "AP-301"),
            "ap4": _dev(s, "00:3A:9A:00:00:04", "192.168.10.40", "network_equipment", "AP-401"),
            "phone": _dev(s, "DA:A1:19:00:00:01", "192.168.10.101", "client_device", "phone"),
            "laptop": _dev(s, "DA:A1:19:00:00:02", "192.168.10.102", "client_device", "laptop"),
        }
        s.commit()
    r = client.post("/api/sites/buildings", json={"name": "Main building"})
    assert r.status_code == 201
    floors = {f["level"]: f["id"] for f in client.get("/api/sites").json()["buildings"][0]["floors"]}
    return client, ids, floors


def test_building_has_five_floors_by_default(site):
    c, _, floors = site
    b = c.get("/api/sites").json()["buildings"][0]
    assert [f["name"] for f in b["floors"]] == ["Floor 5", "Floor 4", "Floor 3", "Floor 2", "Floor 1"]
    assert c.post("/api/sites/buildings", json={"name": "Main building"}).status_code == 409
    r = c.post("/api/sites/buildings", json={"name": "Annex", "floors": 3, "lowest_level": 0})
    names = [f["name"] for f in next(x for x in c.get("/api/sites").json()["buildings"] if x["name"] == "Annex")["floors"]]
    assert r.status_code == 201 and names == ["Floor 2", "Floor 1", "Ground floor"]
    fid = floors[1]
    assert c.post(f"/api/sites/floors/{fid}", json={"name": "Lobby"}).status_code == 200


def test_only_fixed_devices_can_be_placed(site):
    c, ids, floors = site
    r = c.post("/api/sites/assign", json={"device_id": ids["phone"], "floor_id": floors[3]})  # randomized MAC
    assert r.status_code == 400 and r.json()["error"]["code"] == "not_placeable" and "Roaming" in r.json()["error"]["message"]
    assert c.post("/api/sites/assign", json={"device_id": ids["ap3"], "floor_id": floors[3], "notes": "Corridor ceiling"}).status_code == 200
    assert c.post("/api/sites/assign", json={"device_id": ids["ap3"], "floor_id": floors[2]}).status_code == 200  # moved
    f2 = next(f for f in c.get("/api/sites").json()["buildings"][0]["floors"] if f["level"] == 2)
    assert [d["label"] for d in f2["infrastructure"]] == ["AP-301"]
    loc = c.get(f"/api/devices/{ids['ap3']}").json()["location"]
    assert loc["kind"] == "documented" and loc["floor"] == "Floor 2"
    assert c.post("/api/sites/unassign", json={"device_id": ids["ap3"]}).status_code == 200
    assert c.post("/api/sites/unassign", json={"device_id": ids["ap3"]}).status_code == 404


def _assoc(c, ap, client_id, at, source="controller", supports=True):
    with c.app.state.session_factory() as s:
        add_evidence(s, ap, client_id, "wireless_association", source, at, {"ssid": "Staff"}, supports=supports)
        s.commit()


def test_client_floor_estimated_only_from_controller_association(site):
    c, ids, floors = site
    c.post("/api/sites/assign", json={"device_id": ids["ap3"], "floor_id": floors[3]})
    c.post("/api/sites/assign", json={"device_id": ids["ap4"], "floor_id": floors[4]})
    # No association: no estimate, even though the laptop is on the same subnet as the APs.
    assert c.get(f"/api/devices/{ids['laptop']}").json()["location"] is None

    _assoc(c, ids["ap3"], ids["phone"], NOW - timedelta(minutes=5))
    loc = c.get(f"/api/devices/{ids['phone']}").json()["location"]
    assert loc["kind"] == "estimated" and loc["floor"] == "Floor 3" and loc["via_ap"] == "AP-301"
    assert "Not a guaranteed physical location" in loc["note"]
    f3 = next(f for f in c.get("/api/sites").json()["buildings"][0]["floors"] if f["level"] == 3)
    assert [x["label"] for x in f3["estimated_clients"]] == ["phone"]

    # Manual (operator) association evidence is not used for estimates.
    _assoc(c, ids["ap4"], ids["laptop"], NOW, source="manual")
    assert c.get(f"/api/devices/{ids['laptop']}").json()["location"] is None


def test_stale_or_contradicted_association_gives_no_estimate(site):
    c, ids, floors = site
    c.post("/api/sites/assign", json={"device_id": ids["ap3"], "floor_id": floors[3]})
    _assoc(c, ids["ap3"], ids["phone"], NOW - timedelta(days=10))  # stale
    assert c.get(f"/api/devices/{ids['phone']}").json()["location"] is None
    _assoc(c, ids["ap3"], ids["laptop"], NOW - timedelta(minutes=10))
    _assoc(c, ids["ap3"], ids["laptop"], NOW - timedelta(minutes=1), supports=False)  # contradicted
    assert c.get(f"/api/devices/{ids['laptop']}").json()["location"] is None


def test_roaming_client_uses_newest_association(site):
    c, ids, floors = site
    c.post("/api/sites/assign", json={"device_id": ids["ap3"], "floor_id": floors[3]})
    c.post("/api/sites/assign", json={"device_id": ids["ap4"], "floor_id": floors[4]})
    _assoc(c, ids["ap3"], ids["phone"], NOW - timedelta(minutes=30))
    _assoc(c, ids["ap4"], ids["phone"], NOW - timedelta(minutes=2))
    assert c.get(f"/api/devices/{ids['phone']}").json()["location"]["floor"] == "Floor 4"


def test_delete_building_cascades_assignments(site):
    c, ids, floors = site
    c.post("/api/sites/assign", json={"device_id": ids["ap3"], "floor_id": floors[3]})
    bid = c.get("/api/sites").json()["buildings"][0]["id"]
    assert c.post(f"/api/sites/buildings/{bid}/delete", json={}).status_code == 200
    with c.app.state.session_factory() as s:
        assert s.scalar(select(func.count(LocationAssignment.id))) == 0
    assert c.get("/api/audit", params={"action": "site."}).json()["total"] >= 3


# ------------------------------------------------------------------ backup / restore


@pytest.fixture
def dbfile(client):
    approve(client)
    url = client.app.state.settings.resolved_database_url
    return bk.Path(url.removeprefix("sqlite:///"))


def test_backup_verify_restore(dbfile, tmp_path, monkeypatch):
    out = bk.backup(dbfile, tmp_path)
    assert out.name.startswith("spectr-backup-") and bk.verify(out)["schema_version"]
    with pytest.raises(bk.BackupError):
        bk.backup(dbfile, out)  # never overwrites

    monkeypatch.setattr(bk, "server_running", lambda h, p: True)
    with pytest.raises(bk.BackupError, match="Stop it"):
        bk.restore(out, dbfile, host="127.0.0.1", port=8765)

    monkeypatch.setattr(bk, "server_running", lambda h, p: False)
    target = tmp_path / "restored" / "spectr.db"
    target.parent.mkdir()
    target.write_bytes(dbfile.read_bytes())
    info, previous = bk.restore(out, target, host="127.0.0.1", port=8765)
    assert previous is not None and previous.exists() and info["devices"] == 0


def test_verify_rejects_bad_files(tmp_path):
    junk = tmp_path / "junk.db"
    junk.write_bytes(b"not a database")
    with pytest.raises(bk.BackupError, match="not an SQLite"):
        bk.verify(junk)
    other = tmp_path / "other.db"
    con = sqlite3.connect(other)
    con.execute("create table x(a)")
    con.commit()
    con.close()
    with pytest.raises(bk.BackupError, match="not a SPECTR database"):
        bk.verify(other)


def test_cli_backup_and_verify(dbfile, tmp_path, monkeypatch, capsys, settings):
    monkeypatch.setattr(entry, "get_settings", lambda: settings)
    assert entry.main(["backup", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "Backup written" in out and "credentials are not included" in out
    file = next(tmp_path.glob("spectr-backup-*.db"))
    assert entry.main(["verify", str(file)]) == 0
    assert entry.main(["verify", str(tmp_path / "missing.db")]) == 1
    monkeypatch.setattr("builtins.input", lambda _: "no")
    assert entry.main(["restore", str(file)]) == 1  # not confirmed
    with pytest.raises(SystemExit):
        entry.main(["--version"])


# ------------------------------------------------------------------ hardening


def test_hardening_headers(client):
    r = client.get("/api/health")
    assert r.headers["x-permitted-cross-domain-policies"] == "none"
    assert "server" not in {k.lower() for k in r.headers}
