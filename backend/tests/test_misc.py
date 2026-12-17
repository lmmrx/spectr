"""Logging redaction, migrations, interfaces, startup safety."""

import logging
from types import SimpleNamespace

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, inspect

from spectr import __main__ as entry
from spectr.db import Base
from spectr.db.session import run_migrations
from spectr.discovery import interfaces as ifmod
from spectr.logging_setup import REDACTED, RedactingFilter, redact, redact_mapping


def test_redact_strings():
    samples = [
        "password=hunter2",
        "Authorization: Bearer abc.def.ghi",
        '{"api_key": "s3cr3t"}',
        "X-Cisco-Meraki-API-Key: 0123456789abcdef",
        "snmp community=public123 host=10.0.0.1",
        "token='zzz'",
    ]
    for s in samples:
        out = redact(s)
        for secret in ("hunter2", "abc.def.ghi", "s3cr3t", "0123456789abcdef", "public123", "zzz"):
            assert secret not in out, out
        assert REDACTED in out
    assert redact("host=10.0.0.1 state=up") == "host=10.0.0.1 state=up"


def test_redact_mapping():
    out = redact_mapping({"password": "x", "nested": [{"Token": "y", "ok": "fine"}], "note": "secret=z"})
    assert out == {"password": REDACTED, "nested": [{"Token": REDACTED, "ok": "fine"}], "note": f"secret={REDACTED}"}


def test_log_filter_redacts_args():
    rec = logging.LogRecord("t", logging.INFO, "f", 1, "login with %s", ("password=hunter2",), None)
    RedactingFilter().filter(rec)
    assert "hunter2" not in rec.getMessage()


def test_migrations_match_models(tmp_path):
    url = f"sqlite:///{(tmp_path / 'm.db').as_posix()}"
    run_migrations(url)
    run_migrations(url)  # idempotent
    engine = create_engine(url)
    tables = set(inspect(engine).get_table_names())
    expected = {
        "devices", "interfaces", "ip_observations", "subnets", "scan_jobs", "device_observations",
        "topology_edges", "edge_evidence", "metric_samples", "buildings", "floors",
        "location_assignments", "audit_events",
    }
    assert expected <= tables
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    assert diff == [], diff
    engine.dispose()


def test_refuses_non_loopback_bind(monkeypatch, capsys):
    monkeypatch.setattr(entry, "get_settings", lambda: SimpleNamespace(host="0.0.0.0", host_is_loopback=lambda: False))
    assert entry.main([]) == 2
    assert "Refusing to bind" in capsys.readouterr().err


def test_loopback_detection(settings):
    for host, ok in (("127.0.0.1", True), ("localhost", True), ("::1", True), ("0.0.0.0", False), ("192.168.1.5", False)):
        settings.host = host
        assert settings.host_is_loopback() is ok


def test_interface_detection_with_mocked_psutil(monkeypatch):
    import socket

    addr = lambda fam, a, m: SimpleNamespace(family=fam, address=a, netmask=m)
    monkeypatch.setattr(ifmod.psutil, "net_if_addrs", lambda: {
        "lo": [addr(socket.AF_INET, "127.0.0.1", "255.0.0.0")],
        "wlan0": [addr(socket.AF_INET, "10.50.3.20", "255.255.0.0")],
        "eth0": [addr(socket.AF_INET, "192.168.10.50", "255.255.255.0")],
        "down0": [addr(socket.AF_INET, "192.168.99.2", "255.255.255.0")],
        "pub": [addr(socket.AF_INET, "203.0.113.5", "255.255.255.0")],
    })
    monkeypatch.setattr(ifmod.psutil, "net_if_stats", lambda: {
        n: SimpleNamespace(isup=(n != "down0")) for n in ("lo", "wlan0", "eth0", "down0", "pub")
    })
    found = {i.name: i for i in ifmod.detect_interfaces(1024)}
    assert "lo" not in found
    assert found["eth0"].proposed_target == "192.168.10.0/24"
    assert found["wlan0"].proposed_target == "10.50.3.0/24"  # /16 narrowed, not proposed whole
    assert found["down0"].proposed_target is None
    assert found["pub"].proposed_target is None
