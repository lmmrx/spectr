"""Shared fixtures. No test may start a real scan or reach the network.

* ``_no_real_processes`` blocks every subprocess except the Python interpreter
  itself (used to emulate Nmap's process behaviour in runner tests).
* ``_no_network`` blocks outbound socket connections.
"""

from __future__ import annotations

import socket
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from spectr.config import Settings
from spectr.discovery.interfaces import InterfaceInfo
from spectr.discovery.nmap_runner import ExecResult

FIXTURES = Path(__file__).parent / "fixtures"
BASE_URL = "http://127.0.0.1:8765"


@pytest.fixture(autouse=True)
def _no_real_processes(monkeypatch):
    real_popen = subprocess.Popen

    class GuardedPopen(real_popen):  # type: ignore[misc, valid-type]
        def __init__(self, args, *a, **kw):
            exe = args[0] if isinstance(args, (list, tuple)) else args
            if str(exe) != sys.executable:
                raise AssertionError(f"Tests must not start external processes: {args!r}")
            if kw.get("shell"):
                raise AssertionError("shell=True is forbidden")
            super().__init__(args, *a, **kw)

    monkeypatch.setattr(subprocess, "Popen", GuardedPopen)


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    real_connect = socket.socket.connect

    def guarded(self, address):
        host = address[0] if isinstance(address, tuple) else address
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise AssertionError(f"Tests must not open network connections: {address!r}")
        return real_connect(self, address)

    monkeypatch.setattr(socket.socket, "connect", guarded)


def fixture_bytes(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(_env_file=None, data_dir=tmp_path / "data", nmap_path=None)


class FakeExecutor:
    """Stands in for Nmap. Optionally blocks until cancelled."""

    def __init__(self, result: ExecResult | None = None, block: bool = False, raise_exc: Exception | None = None):
        self.result = result or ExecResult(stdout=fixture_bytes("discovery_ok.xml"), stderr_tail="", returncode=0)
        self.block = block
        self.raise_exc = raise_exc
        self.calls: list[list[str]] = []
        self.started = threading.Event()

    def run(self, args, timeout, cancel, max_output):
        self.calls.append(list(args))
        self.started.set()
        if self.raise_exc:
            raise self.raise_exc
        if self.block:
            if cancel.wait(10):
                return ExecResult(stdout=self.result.stdout, stderr_tail="", returncode=None, cancelled=True)
            return ExecResult(stdout=b"", stderr_tail="", returncode=None, timed_out=True)
        return self.result


FAKE_IFACES = [
    InterfaceInfo(
        name="Ethernet", is_up=True, address="192.168.10.50", netmask="255.255.255.0",
        network="192.168.10.0/24", address_count=256, mac="00-11-22-33-44-55",
        proposed_target="192.168.10.0/24",
    )
]


@pytest.fixture
def fake_executor() -> FakeExecutor:
    return FakeExecutor()


@pytest.fixture
def make_client(settings, monkeypatch):
    from spectr.api import routes_scans
    from spectr.api import routes_system
    from spectr.api.app import create_app

    monkeypatch.setattr(routes_scans, "detect_interfaces", lambda _max: list(FAKE_IFACES))
    monkeypatch.setattr(routes_system, "detect_interfaces", lambda _max: list(FAKE_IFACES))
    monkeypatch.setattr(routes_scans, "find_nmap", lambda _s: "nmap")

    clients = []

    def _make(executor=None, authed: bool = True, **app_kwargs) -> TestClient:
        ex = executor or FakeExecutor()
        app = create_app(settings, executor_factory=lambda: ex, configure_logs=False, start_worker=False, **app_kwargs)
        client = TestClient(app, base_url=BASE_URL)
        client.__enter__()
        clients.append(client)
        if authed:
            csrf = client.get("/api/session").json()["csrf_token"]
            client.headers["X-CSRF-Token"] = csrf
        return client

    yield _make
    for c in clients:
        c.__exit__(None, None, None)


@pytest.fixture
def client(make_client, fake_executor):
    return make_client(fake_executor)


def approve(client, cidr="192.168.10.0/24", label="Staff LAN"):
    r = client.post("/api/scopes", json={"cidr": cidr, "confirm_cidr": cidr, "label": label})
    assert r.status_code == 201, r.text
    return r.json()


def preview(client, target="192.168.10.0/24", **extra):
    return client.post("/api/scans/preview", json={"target": target, **extra})


def start_scan(client, target="192.168.10.0/24"):
    p = preview(client, target)
    assert p.status_code == 200, p.text
    return client.post("/api/scans", json={"preview_token": p.json()["preview_token"], "confirmed_target": target})
