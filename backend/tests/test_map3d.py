"""3D map: building layouts, room positions and the scene endpoint."""

import json
from datetime import UTC, datetime

import pytest
from conftest import approve, start_scan

from spectr.db.models import Device
from spectr.sites.layout import home_template

NOW = datetime.now(UTC)


@pytest.fixture
def home(client):
    """A 2-floor building with the home template, and the mocked scan's devices."""
    approve(client)
    start_scan(client)
    assert client.app.state.scan_manager.wait(15)
    with client.app.state.session_factory() as s:  # one more fixed device: an identified printer
        s.add(Device(identity_key="mac:00:80:77:00:00:01", identity_basis="mac", mac="00:80:77:00:00:01", last_ip="192.168.10.60",
                     device_class="printer", class_confidence=0.6, first_seen=NOW, last_seen=NOW))
        s.commit()
    bid = client.post("/api/sites/buildings", json={"name": "Home", "floors": 2, "lowest_level": 0}).json()["id"]
    r = client.post(f"/api/sites/buildings/{bid}/layout/template", json={"template": "home"})
    assert r.status_code == 200, r.text
    devices = {d["last_ip"]: d for d in client.get("/api/devices").json()["items"]}
    floors = {f["level"]: f["id"] for f in client.get(f"/api/sites/buildings/{bid}/scene").json()["floors"]}
    return client, bid, devices, floors


def scene(c, bid):
    return c.get(f"/api/sites/buildings/{bid}/scene").json()


def test_default_layout_is_open_plan_per_floor(client):
    bid = client.post("/api/sites/buildings", json={"name": "Hotel", "floors": 5, "lowest_level": 0}).json()["id"]
    s = scene(client, bid)
    assert s["layout_is_default"] is True
    assert [r["name"] for r in s["layout"]["rooms"]] == [f"{n} (open plan)" for n in ("Ground floor", "Floor 1", "Floor 2", "Floor 3", "Floor 4")]
    assert s["layout"]["walls"] and all(r["rects"] for r in s["layout"]["rooms"])


def test_every_device_appears_exactly_once(home):
    c, bid, devices, floors = home
    s = scene(c, bid)
    placed = [d["id"] for d in s["devices"] if d["status"] in ("placed", "tentative")]
    in_trays = sum(s["trays"].values(), [])
    assert sorted(placed + in_trays) == sorted(d["id"] for d in s["devices"])
    assert len(s["devices"]) == len(devices)
    by_ip = {d["ip"]: d for d in s["devices"]}
    assert by_ip["192.168.10.21"]["status"] == "roaming"        # randomized MAC
    assert by_ip["192.168.10.77"]["status"] == "unidentified"   # nothing known
    assert by_ip["192.168.10.1"]["status"] == "unplaced"        # fixed, no location yet


def test_place_in_room_and_mark_tentative(home):
    c, bid, devices, floors = home
    router = devices["192.168.10.1"]["id"]
    r = c.post("/api/sites/assign", json={"device_id": router, "floor_id": floors[0], "room": "hall", "x": 8.4, "z": 4.4})
    assert r.status_code == 200, r.text
    d = next(d for d in scene(c, bid)["devices"] if d["id"] == router)
    assert (d["status"], d["room"], d["x"], d["z"], d["floor"]) == ("placed", "hall", 8.4, 4.4, 0)
    c.post("/api/sites/assign", json={"device_id": router, "floor_id": floors[0], "room": "hall", "x": 8.4, "z": 4.4, "tentative": True})
    assert next(d for d in scene(c, bid)["devices"] if d["id"] == router)["status"] == "tentative"
    # The Buildings & floors page and the device page see the same location.
    assert c.get(f"/api/devices/{router}").json()["location"]["kind"] == "documented"


@pytest.mark.parametrize(
    "body,code",
    [
        ({"room": "hall", "x": 2.0, "z": 2.0}, "bad_position"),        # outside the hall's box
        ({"room": "hall", "x": 6.8, "z": 6.5}, None),                  # on the stairs: allowed on the ground floor
        ({"room": "bed1", "x": 2.0, "z": 2.0}, "bad_position"),        # bed1 is upstairs, not on floor 0
        ({"room": "nowhere", "x": 1.0, "z": 1.0}, "bad_position"),
        ({"room": "hall"}, "position_required"),
    ],
)
def test_position_rules(home, body, code):
    c, bid, devices, floors = home
    r = c.post("/api/sites/assign", json={"device_id": devices["192.168.10.1"]["id"], "floor_id": floors[0], **body})
    if code is None:
        assert r.status_code == 200
    else:
        assert r.status_code == 400 and r.json()["error"]["code"] == code


def test_no_placement_over_the_stairwell(home):
    c, bid, devices, floors = home
    r = c.post("/api/sites/assign", json={"device_id": devices["192.168.10.1"]["id"], "floor_id": floors[1], "room": "landing", "x": 6.7, "z": 6.0})
    assert r.status_code == 400 and "stairwell" in r.json()["error"]["message"]


def test_roaming_and_unidentified_cannot_be_placed(home):
    c, bid, devices, floors = home
    for ip, word in (("192.168.10.21", "Roaming"), ("192.168.10.77", "Unidentified")):
        r = c.post("/api/sites/assign", json={"device_id": devices[ip]["id"], "floor_id": floors[0], "room": "hall", "x": 8, "z": 5})
        assert r.status_code == 400 and word in r.json()["error"]["message"]


def test_floor_only_assignment_goes_to_its_own_tray(home):
    c, bid, devices, floors = home
    printer = devices["192.168.10.60"]["id"]
    assert c.post("/api/sites/assign", json={"device_id": printer, "floor_id": floors[1]}).status_code == 200
    s = scene(c, bid)
    assert printer in s["trays"]["floor_only"]
    assert next(d for d in s["devices"] if d["id"] == printer)["floor_name"] == "Floor 1"


def test_invalid_layout_is_rejected_with_every_problem(home):
    c, bid, _, _ = home
    bad = home_template()
    bad["rooms"][1]["x"] = 5          # kitchen now overlaps the living room
    bad["furniture"][0]["room"] = "garage"
    bad["walk"][1]["x"] = 6.75        # through the stairs
    r = c.post(f"/api/sites/buildings/{bid}/layout", json={"layout": bad})
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_layout"
    msg = r.json()["error"]["message"]
    assert "overlap" in msg and "garage" in msg
    assert c.get("/api/audit", params={"action": "site.layout", "outcome": "denied"}).json()["total"] == 1


def test_layout_change_protects_placed_devices(home):
    c, bid, devices, floors = home
    router = devices["192.168.10.1"]["id"]
    c.post("/api/sites/assign", json={"device_id": router, "floor_id": floors[0], "room": "hall", "x": 8.4, "z": 4.4})
    r = c.post(f"/api/sites/buildings/{bid}/layout/template", json={"template": "open_plan"})
    assert r.status_code == 409 and r.json()["error"]["code"] == "placements_affected"
    assert next(d for d in scene(c, bid)["devices"] if d["id"] == router)["room"] == "hall"  # unchanged
    r = c.post(f"/api/sites/buildings/{bid}/layout/template", json={"template": "open_plan", "force": True})
    assert r.status_code == 200 and r.json()["unplaced"] == 1
    d = next(d for d in scene(c, bid)["devices"] if d["id"] == router)
    assert d["status"] == "floor_only" and d["floor"] == 0   # keeps its floor, loses the room position


def test_import_standalone_layout_with_ip_placements(home):
    c, bid, devices, floors = home
    layout = home_template()
    layout["placements"] = {
        "192.168.10.1": {"room": "hall", "x": 8.4, "z": 4.4},
        "192.168.10.60": {"room": "office", "x": 2.0, "z": 7.2, "tentative": True},
        "192.168.10.21": {"room": "living", "x": 2, "z": 2},     # roaming: skipped
        "10.9.9.9": {"room": "hall", "x": 8, "z": 5},            # unknown IP: skipped
    }
    r = c.post(f"/api/sites/buildings/{bid}/layout", json={"layout": layout})
    assert r.status_code == 200 and (r.json()["placements_imported"], r.json()["placements_skipped"]) == (2, 2)
    by_ip = {d["ip"]: d for d in scene(c, bid)["devices"]}
    assert by_ip["192.168.10.60"]["status"] == "tentative" and by_ip["192.168.10.60"]["room"] == "office"


def test_home_template_needs_two_floors(client):
    bid = client.post("/api/sites/buildings", json={"name": "Bungalow", "floors": 1}).json()["id"]
    r = client.post(f"/api/sites/buildings/{bid}/layout/template", json={"template": "home"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "too_few_floors"


APARTMENT_ROOMS = {"Bedroom 1", "Bedroom 2", "Bathroom", "Storage", "Balcony", "Living room", "Entry hall", "Kitchen"}


def test_apartment_template_on_one_floor(client):
    bid = client.post("/api/sites/buildings", json={"name": "Flat", "floors": 1}).json()["id"]
    r = client.post(f"/api/sites/buildings/{bid}/layout/template", json={"template": "apartment"})
    assert r.status_code == 200, r.text
    s = scene(client, bid)
    assert s["layout_is_default"] is False
    assert {r["name"] for r in s["layout"]["rooms"]} == APARTMENT_ROOMS
    assert {r["id"] for r in s["layout"]["rooms"]} >= {"bed1", "bed2", "living", "balcony", "kitchen"}
    assert not any(f["type"] == "stairs" for f in s["layout"]["furniture"])
    assert not any("opening" in r for r in s["layout"]["rooms"])


@pytest.mark.parametrize("floors,lowest", [(3, 0), (4, -1)])
def test_apartment_template_repeats_with_stairs(client, floors, lowest):
    bid = client.post("/api/sites/buildings", json={"name": "Block", "floors": floors, "lowest_level": lowest}).json()["id"]
    r = client.post(f"/api/sites/buildings/{bid}/layout/template", json={"template": "apartment"})
    assert r.status_code == 200, r.text
    lay = scene(client, bid)["layout"]
    levels = list(range(lowest, lowest + floors))
    for lv in levels:
        on = [r for r in lay["rooms"] if r["floor"] == lv]
        assert len(on) == 8
        assert any(r["id"] == f"L{lv}_kitchen" for r in on)
    stairs_rooms = {f["room"] for f in lay["furniture"] if f["type"] == "stairs"}
    assert stairs_rooms == {f"L{lv}_storage" for lv in levels[:-1]}  # stairs up from all but the top floor
    assert {r["floor"] for r in lay["rooms"] if "opening" in r} == set(levels[1:])  # stairwell above all but the lowest


def _hotel_layout(levels: list[int]) -> dict:
    """37 spaces per floor (28 rooms, 2 stairs, halls, service rooms): over the old 120-room cap."""
    rooms, doors = [], []
    for lv in levels:
        rooms.append({"id": f"L{lv}_hall", "floor": lv, "x": 0, "z": 7.5, "w": 133.2, "d": 2.4})
        for i in range(36):
            rooms.append({"id": f"L{lv}_r{i}", "floor": lv, "name": f"Room {lv}{i:02d} with a long descriptive name",
                          "x": i * 3.7, "z": 0, "w": 3.7, "d": 7.5})
            doors.append({"floor": lv, "x": i * 3.7 + 0.9, "z": 7.5, "width": 0.9})
    return {"description": "Typical floor. " * 3000,  # pads past 64 KB, as a pretty-printed layout.json would
            "house": {"width": 133.2, "depth": 9.9}, "rooms": rooms, "doors": doors, "furniture": [], "walk": []}


def test_large_hotel_layout_is_accepted(client):
    bid = client.post("/api/sites/buildings", json={"name": "Hotel", "floors": 5, "lowest_level": 1}).json()["id"]
    body = {"layout": _hotel_layout([1, 2, 3, 4, 5])}
    assert len(json.dumps(body)) > 64 * 1024  # bigger than the general request cap
    r = client.post(f"/api/sites/buildings/{bid}/layout", json=body)
    assert r.status_code == 200, r.text
    assert r.json()["rooms"] == 185


def test_general_body_cap_still_applies_elsewhere(client):
    r = client.post("/api/scopes", json={"cidr": "10.0.0.0/24", "confirm_cidr": "10.0.0.0/24", "label": "x" * (70 * 1024)})
    assert r.status_code == 413 and r.json()["error"]["code"] == "too_large"


def test_links_only_between_placed_devices(home):
    from spectr.topology.service import add_evidence

    c, bid, devices, floors = home
    router, printer = devices["192.168.10.1"]["id"], devices["192.168.10.60"]["id"]
    with c.app.state.session_factory() as s:
        add_evidence(s, router, printer, "physical_link", "lldp", NOW)
        s.commit()
    assert scene(c, bid)["links"] == []  # neither is placed yet
    c.post("/api/sites/assign", json={"device_id": router, "floor_id": floors[0], "room": "hall", "x": 8.4, "z": 4.4})
    c.post("/api/sites/assign", json={"device_id": printer, "floor_id": floors[0], "room": "office", "x": 2.0, "z": 7.2})
    links = scene(c, bid)["links"]
    assert len(links) == 1 and links[0]["verification_state"] == "verified"
