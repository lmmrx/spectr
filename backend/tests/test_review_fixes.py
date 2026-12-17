"""Regression tests for issues found in the code review."""

import ipaddress
import os
import subprocess
import threading
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from spectr.db.models import Device, ScanJob, ScanStatus
from spectr.db.session import make_engine, make_session_factory, run_migrations
from spectr.discovery import nmap_runner
from spectr.inventory.classify import classify
from spectr.scanning.gate import ActivityGate
from spectr.scanning.manager import ScanBusy, ScanManager

NOW = datetime.now(UTC)


def test_device_search_treats_underscore_and_percent_literally(client):
    with client.app.state.session_factory() as s:
        for i, name in enumerate(("esp_a1b2", "espxa1b2", "plug100%")):
            s.add(Device(identity_key=f"ip:192.168.10.{i + 2}", identity_basis="ip_only", hostname=name,
                         last_ip=f"192.168.10.{i + 2}", first_seen=NOW, last_seen=NOW))
        s.commit()
    found = lambda q: sorted(d["hostname"] for d in client.get("/api/devices", params={"q": q}).json()["items"])
    assert found("esp_") == ["esp_a1b2"]          # "_" is not a wildcard
    assert found("100%") == ["plug100%"]          # "%" is not a wildcard
    assert found("ESP") == ["esp_a1b2", "espxa1b2"]  # still case-insensitive


@pytest.mark.parametrize(
    "vendor,expected",
    [
        ("TCL King Electrical Appliances", "tv_media"),
        ("Etcl Systems", "unknown"),          # contains "tcl" but is not TCL
        ("AVM GmbH", "network_equipment"),
        ("Savm Industries", "unknown"),       # contains "avm"
        ("Dell Inc.", "computer"),
        ("Mendell Labs", "unknown"),          # contains "dell"
    ],
)
def test_vendor_matching_uses_whole_words(vendor, expected):
    assert classify(vendor, None, False, set()).device_class == expected


def test_nmap_version_is_cached_until_the_binary_changes(tmp_path, monkeypatch):
    fake = tmp_path / "nmap.exe"
    fake.write_text("x")
    calls = []

    def fake_run(args, **kw):
        calls.append(args)
        return SimpleNamespace(stdout=b"Nmap version 7.99 ( https://nmap.org )\n")

    monkeypatch.setattr(subprocess, "run", fake_run)
    nmap_runner._nmap_version_cached.cache_clear()
    assert nmap_runner.nmap_version(str(fake)) == "7.99"
    assert nmap_runner.nmap_version(str(fake)) == "7.99"
    assert len(calls) == 1  # polled twice, ran once
    st = os.stat(fake)
    os.utime(fake, ns=(st.st_atime_ns, st.st_mtime_ns + 10_000_000_000))  # "upgrade"
    nmap_runner.nmap_version(str(fake))
    assert len(calls) == 2
    assert nmap_runner.nmap_version(str(tmp_path / "missing.exe")) is None


def test_thread_start_failure_releases_gate_and_fails_job(settings, monkeypatch):
    settings.data_dir.mkdir(parents=True)
    run_migrations(settings.resolved_database_url)
    sf = make_session_factory(make_engine(settings.resolved_database_url))
    gate = ActivityGate()
    m = ScanManager(sf, settings, lambda: None, gate)

    def create(s):
        job = ScanJob(target_cidr="192.168.10.0/24", scan_type="host_discovery", initiated_by="t", address_count=256)
        s.add(job)
        s.flush()
        return job

    def boom(self):
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(threading.Thread, "start", boom)
    with pytest.raises(ScanBusy):
        m.launch(create, ["-sn"], ipaddress.ip_network("192.168.10.0/24"))
    assert gate.holder is None
    with sf() as s:
        assert s.query(ScanJob).one().status == ScanStatus.FAILED


def test_busy_message_names_the_gate_holder(settings):
    settings.data_dir.mkdir(parents=True)
    run_migrations(settings.resolved_database_url)
    gate = ActivityGate()
    gate.try_acquire("integration")
    m = ScanManager(make_session_factory(make_engine(settings.resolved_database_url)), settings, lambda: None, gate)
    with pytest.raises(ScanBusy, match="integration check"):
        m.launch(lambda s: None, [], ipaddress.ip_network("192.168.10.0/24"))
