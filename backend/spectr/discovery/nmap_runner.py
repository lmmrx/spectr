"""Building Nmap arguments and running Nmap safely.

* Arguments are a fixed list built here; the only variable parts are numbers
  from settings and a target already normalized by :mod:`ipaddress`.
* ``shell=False`` always. stdin is closed.
* Overall deadline, output-size cap and cancellation are enforced by polling;
  the process is terminated, then killed if it does not exit.
"""

from __future__ import annotations

import contextlib
import ipaddress
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from functools import lru_cache
from typing import Protocol

from spectr.config import Settings
from spectr.db.models import ScanType


def build_nmap_args(target: ipaddress.IPv4Network, scan_type: str, settings: Settings) -> list[str]:
    common = [
        "-T3",
        "--max-retries", str(settings.nmap_max_retries),
        "--host-timeout", f"{settings.nmap_host_timeout_seconds}s",
        "--max-rate", str(settings.nmap_max_rate),
        "--reason",
        "-oX", "-",
    ]
    if scan_type == ScanType.HOST_DISCOVERY:
        args = ["-sn", *common]
    elif scan_type == ScanType.SERVICE_LIGHT:
        if not settings.enable_service_scan:
            raise ValueError("Service checks are disabled by configuration.")
        # TCP connect to a handful of common ports. No version probes, no scripts, no OS detection.
        args = ["-sT", "--top-ports", str(settings.service_scan_top_ports), *common]
    else:
        raise ValueError(f"Unknown scan type: {scan_type}")
    return [*args, str(target)]


@dataclass
class ExecResult:
    stdout: bytes
    stderr_tail: str
    returncode: int | None
    timed_out: bool = False
    cancelled: bool = False
    truncated: bool = False


class NmapExecutor(Protocol):
    def run(self, args: list[str], timeout: float, cancel: threading.Event, max_output: int) -> ExecResult: ...


class SubprocessNmapExecutor:
    def __init__(self, nmap_path: str):
        self.nmap_path = nmap_path

    def run(self, args: list[str], timeout: float, cancel: threading.Event, max_output: int) -> ExecResult:
        cmd = [self.nmap_path, *args]
        kwargs: dict = {}
        if sys.platform == "win32":
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        proc = subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False, **kwargs
        )
        out = _CappedReader(proc.stdout, max_output)
        err = _CappedReader(proc.stderr, 64 * 1024)
        out.start()
        err.start()

        deadline = time.monotonic() + timeout
        timed_out = cancelled = False
        while proc.poll() is None:
            if cancel.is_set():
                cancelled = True
                break
            if time.monotonic() > deadline:
                timed_out = True
                break
            if out.overflowed:
                break
            cancel.wait(0.2)

        if proc.poll() is None:
            _stop(proc)
        out.join(5)
        err.join(5)
        return ExecResult(
            stdout=out.data(),
            stderr_tail=err.data()[-2000:].decode("utf-8", "replace"),
            returncode=proc.returncode,
            timed_out=timed_out,
            cancelled=cancelled,
            truncated=out.overflowed,
        )


def _stop(proc: subprocess.Popen) -> None:
    proc.terminate()
    try:
        proc.wait(5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(5)


class _CappedReader(threading.Thread):
    """Reads a pipe in a thread, keeping at most ``cap`` bytes."""

    def __init__(self, pipe, cap: int):
        super().__init__(daemon=True)
        self._pipe = pipe
        self._cap = cap
        self._chunks: list[bytes] = []
        self._size = 0
        self.overflowed = False

    def run(self) -> None:
        try:
            while True:
                chunk = self._pipe.read(65536)
                if not chunk:
                    break
                if self._size + len(chunk) > self._cap:
                    keep = self._cap - self._size
                    if keep > 0:
                        self._chunks.append(chunk[:keep])
                        self._size += keep
                    self.overflowed = True
                    # keep draining so the child never blocks on a full pipe
                    continue
                self._chunks.append(chunk)
                self._size += len(chunk)
        finally:
            with contextlib.suppress(OSError):
                self._pipe.close()

    def data(self) -> bytes:
        return b"".join(self._chunks)


def find_nmap(settings: Settings) -> str | None:
    return settings.nmap_path or shutil.which("nmap")


_VERSION_RE = re.compile(r"Nmap version (\S+)")


def nmap_version(path: str) -> str | None:
    """Nmap's version, from ``nmap --version`` (no network traffic).

    Cached per binary and modification time: the status page polls often, and
    this must not start a new process every time. Upgrading Nmap refreshes it.
    """
    try:
        mtime = os.stat(path).st_mtime_ns
    except OSError:
        return None
    return _nmap_version_cached(path, mtime)


@lru_cache(maxsize=8)
def _nmap_version_cached(path: str, _mtime: int) -> str | None:
    kwargs: dict = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    try:
        res = subprocess.run(
            [path, "--version"], capture_output=True, timeout=10, shell=False, stdin=subprocess.DEVNULL, check=False, **kwargs
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = _VERSION_RE.search(res.stdout[:4096].decode("utf-8", "replace"))
    return m.group(1)[:32] if m else None
