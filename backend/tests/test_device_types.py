"""Device type detection: classifier rules, gateway detection, manual override, reclassification."""

import pytest
from conftest import approve, start_scan
from sqlalchemy import select

import spectr.discovery.interfaces as ifmod
from spectr.db.models import Device
from spectr.inventory.classify import DEVICE_TYPES, MAX_CONFIDENCE, classify
from spectr.inventory.service import reclassify_all
from datetime import UTC


@pytest.mark.parametrize(
    "vendor,hostname,randomized,ports,gateway,expected",
    [
        (None, "iPhone-de-Ana", False, set(), False, "phone"),
        (None, "android-4f2a9c", True, set(), False, "phone"),
        (None, "DESKTOP-4KQ2LM8", False, set(), False, "computer"),
        (None, "Annas-MacBook-Air.local", False, set(), False, "computer"),
        (None, "LGwebOSTV", False, set(), False, "tv_media"),
        (None, "chromecast-living", False, set(), False, "tv_media"),
        (None, "BRN3C2AF4112233", False, set(), False, "printer"),
        (None, "ps5-console", False, set(), False, "game_console"),
        (None, "ipcam-lobby", False, set(), False, "camera"),
        (None, "esp_a1b2c3", False, set(), False, "iot"),
        (None, "diskstation", False, set(), False, "nas"),
        (None, "core-sw1.hotel.local", False, set(), False, "switch"),
        (None, "ap-301", False, set(), False, "access_point"),
        ("Hangzhou Hikvision Digital Technology", None, False, set(), False, "camera"),
        ("Espressif Inc.", None, False, set(), False, "iot"),
        ("Brother Industries", None, False, {9100}, False, "printer"),
        ("Synology Incorporated", None, False, set(), False, "nas"),
        ("Nintendo Co.", None, False, set(), False, "game_console"),
        ("Cisco Systems", None, False, set(), False, "network_equipment"),
        ("Cisco Systems", "floor2-sw", False, set(), False, "switch"),
        ("TP-Link Technologies", None, False, set(), True, "router"),
        (None, None, False, set(), True, "router"),
        ("Apple, Inc.", None, False, set(), False, "client_device"),
        ("Apple, Inc.", "Annas-iPhone", False, set(), False, "phone"),
        ("Samsung Electronics", "Samsung-TV", False, set(), False, "tv_media"),
        (None, None, False, {554}, False, "camera"),
        (None, None, False, set(), False, "unknown"),
    ],
)
def test_classifier(vendor, hostname, randomized, ports, gateway, expected):
    c = classify(vendor, hostname, randomized, ports, is_gateway=gateway)
    assert c.device_class == expected, c
    assert c.device_class in DEVICE_TYPES
    assert 0 <= c.confidence <= MAX_CONFIDENCE
    assert c.reason


def test_signals_combine_and_stay_below_certainty():
    c = classify("Brother Industries", "BRN3C2AF4112233", False, {9100, 631})
    assert c.device_class == "printer" and c.confidence == MAX_CONFIDENCE
    assert "hostname" in c.reason and "manufacturer" in c.reason and "printing port" in c.reason


def test_nintendo_switch_is_not_a_network_switch():
    assert classify(None, "nintendo-switch", False, set()).device_class == "game_console"


WINDOWS_ROUTE = """
IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0    192.168.128.1  192.168.155.188     35
===========================================================================
"""
LINUX_ROUTE = (
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
    "eth0\t00000000\t010AA8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
    "eth0\t000AA8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
)


def test_gateway_parsers():
    assert ifmod.parse_windows_route(WINDOWS_ROUTE) == {"192.168.128.1"}
    assert ifmod.parse_linux_route(LINUX_ROUTE) == {"192.168.10.1"}
    assert ifmod.parse_mac_route("   route to: default\n    gateway: 10.0.0.1\n  interface: en0\n") == {"10.0.0.1"}
    assert ifmod.parse_windows_route("garbage 0.0.0.0 0.0.0.0 999.1.1.1 x") == set()


def test_gateway_detection_never_raises(monkeypatch):
    monkeypatch.setattr(ifmod.shutil, "which", lambda _x: "route")
    monkeypatch.setattr(ifmod.sys, "platform", "win32")
    # The test guard forbids external processes; detection must swallow that.
    assert ifmod.default_gateways() == set()


def test_scan_marks_gateway_as_router(client, monkeypatch):
    monkeypatch.setattr(ifmod, "default_gateways", lambda: {"192.168.10.1"})
    approve(client)
    start_scan(client)
    assert client.app.state.scan_manager.wait(15)
    devices = {d["last_ip"]: d for d in client.get("/api/devices").json()["items"]}
    gw = devices["192.168.10.1"]
    assert gw["device_class"] == "router" and "default gateway" in gw["class_reason"]
    assert devices["192.168.10.40"]["device_class"] == "computer"  # hostname "frontdesk-pc"
    assert client.get("/api/devices", params={"device_class": "router"}).json()["total"] == 1


def test_manual_type_wins_and_can_be_reset(client):
    approve(client)
    start_scan(client)
    client.app.state.scan_manager.wait(15)
    dev = next(d for d in client.get("/api/devices").json()["items"] if d["last_ip"] == "192.168.10.77")
    assert dev["device_class"] == "unknown"
    r = client.post(f"/api/devices/{dev['id']}/type", json={"device_class": "camera"})
    assert r.status_code == 200 and r.json()["class_source"] == "manual" and r.json()["class_confidence"] == 1.0

    start_scan(client)  # a new scan must not overwrite the operator's choice
    client.app.state.scan_manager.wait(15)
    assert client.get(f"/api/devices/{dev['id']}").json()["device_class"] == "camera"

    r = client.post(f"/api/devices/{dev['id']}/type", json={"device_class": "auto"})
    assert r.json()["class_source"] == "auto" and r.json()["device_class"] == "unknown"
    assert client.post(f"/api/devices/{dev['id']}/type", json={"device_class": "toaster"}).status_code == 400
    assert any(e["action"] == "device.set_type" for e in client.get("/api/audit").json()["items"])
    types = client.get("/api/device-types").json()
    assert {"key": "phone", "label": "Phone or tablet"} in types


def test_reclassify_existing_devices(client):
    from datetime import datetime

    now = datetime.now(UTC)
    with client.app.state.session_factory() as s:
        s.add(Device(identity_key="ip-host:192.168.10.9|iphone-de-ana", identity_basis="ip_hostname", hostname="iphone-de-ana",
                     last_ip="192.168.10.9", device_class="unknown", first_seen=now, last_seen=now))
        s.add(Device(identity_key="ip:192.168.10.8", identity_basis="ip_only", last_ip="192.168.10.8", hostname="lgwebostv",
                     device_class="printer", class_source="manual", first_seen=now, last_seen=now))
        s.commit()
        assert reclassify_all(s) == 1
        s.commit()
        by_ip = {d.last_ip: d for d in s.scalars(select(Device))}
    assert by_ip["192.168.10.9"].device_class == "phone"
    assert by_ip["192.168.10.8"].device_class == "printer"  # manual untouched


def test_router_type_can_be_placed_on_floor(client):
    from datetime import datetime

    now = datetime.now(UTC)
    with client.app.state.session_factory() as s:
        s.add(Device(identity_key="mac:00:11:22:33:44:55", identity_basis="mac", mac="00:11:22:33:44:55", last_ip="192.168.10.1",
                     device_class="router", first_seen=now, last_seen=now))
        s.commit()
        dev_id = s.scalar(select(Device.id))
    client.post("/api/sites/buildings", json={"name": "Main"})
    floor = client.get("/api/sites").json()["buildings"][0]["floors"][0]["id"]
    assert client.post("/api/sites/assign", json={"device_id": dev_id, "floor_id": floor}).status_code == 200
