import ipaddress
import subprocess
import sys
import threading
import time

import pytest
from conftest import FIXTURES

from spectr.discovery.nmap_runner import SubprocessNmapExecutor, build_nmap_args

FAKE = str(FIXTURES / "fake_nmap.py")
NET = ipaddress.ip_network("192.168.10.0/24")


def run(mode, timeout=10.0, cancel=None, max_output=10 * 1024 * 1024):
    ex = SubprocessNmapExecutor(sys.executable)
    return ex.run([FAKE, mode], timeout, cancel or threading.Event(), max_output)


def test_build_args_discovery(settings):
    args = build_nmap_args(NET, "host_discovery", settings)
    assert args[0] == "-sn" and args[-1] == "192.168.10.0/24"
    assert "--max-rate" in args and "--host-timeout" in args and args[args.index("-oX"):args.index("-oX") + 2] == ["-oX", "-"]
    for forbidden in ("-O", "-sV", "--script", "-A", "-sU"):
        assert forbidden not in args


def test_service_scan_disabled_by_default(settings):
    with pytest.raises(ValueError):
        build_nmap_args(NET, "service_light", settings)
    settings.enable_service_scan = True
    args = build_nmap_args(NET, "service_light", settings)
    assert args[:3] == ["-sT", "--top-ports", "20"] and "-sV" not in args


def test_unknown_scan_type(settings):
    with pytest.raises(ValueError):
        build_nmap_args(NET, "aggressive", settings)


def test_guard_blocks_real_nmap():
    with pytest.raises(AssertionError):
        subprocess.Popen(["nmap", "-sn", "192.168.10.0/24"])


def test_successful_run():
    res = run("ok")
    assert res.returncode == 0 and not (res.timed_out or res.cancelled or res.truncated)
    assert b"<nmaprun" in res.stdout


def test_nonzero_exit_captures_stderr():
    res = run("fail")
    assert res.returncode == 1 and "Failed to resolve" in res.stderr_tail


def test_timeout_kills_process():
    t0 = time.monotonic()
    res = run("sleep", timeout=0.5)
    assert res.timed_out and time.monotonic() - t0 < 10
    assert b"<nmaprun>" in res.stdout  # partial output kept


def test_cancel_stops_process():
    cancel = threading.Event()
    threading.Timer(0.5, cancel.set).start()
    t0 = time.monotonic()
    res = run("sleep", cancel=cancel)
    assert res.cancelled and time.monotonic() - t0 < 10


def test_output_cap():
    res = run("flood", max_output=256 * 1024)
    assert res.truncated and len(res.stdout) == 256 * 1024
