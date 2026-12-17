"""Optional reachability monitoring.

Safety rules:
* Off by default. Turning it on needs explicit operator confirmation.
* Paused at every application start, so nothing probes until an operator resumes it.
* Only devices the operator picked, capped at ``monitor_max_targets``.
* Each target IP must be inside an approved scope at check time; otherwise it is skipped.
* One Nmap host-discovery run per cycle for all targets, through the shared
  activity gate: never at the same time as a scan.
* A failed *check* (Nmap error, timeout, cancel) records nothing against devices.
* A device that does not answer is "not responding"; only after
  ``failure_threshold`` consecutive misses is it "unreachable". It is never called offline.
* If the answering host's MAC differs from the device's known MAC, the IP has
  probably been reassigned; that is recorded as ``identity_mismatch``, not as reachable.
"""

from __future__ import annotations

import ipaddress
import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from spectr import audit, settings_store
from spectr.config import Settings
from spectr.db.base import utcnow
from spectr.db.models import Device, MetricSample, MonitorTarget
from spectr.discovery.nmap_parser import parse_nmap_xml
from spectr.discovery.nmap_runner import NmapExecutor
from spectr.maintenance.retention import apply_retention
from spectr.scanning.gate import ActivityGate
from spectr.scope.service import find_covering_scope

log = logging.getLogger(__name__)
SYSTEM_ACTOR = "spectr-system"
SOURCE = "monitor"

REACHABLE = "reachable"
NOT_RESPONDING = "not_responding"
UNREACHABLE = "unreachable"
IDENTITY_MISMATCH = "identity_mismatch"
OUT_OF_SCOPE = "skipped_out_of_scope"
NO_IP = "skipped_no_ip"


def build_monitor_args(ips: list[str], settings: Settings) -> list[str]:
    for ip in ips:
        ipaddress.IPv4Address(ip)  # raises on anything that is not a plain IPv4 address
    return [
        "-sn", "-n", "-T3",
        "--max-retries", str(settings.nmap_max_retries),
        "--host-timeout", f"{settings.monitor_host_timeout_seconds}s",
        "--max-rate", str(settings.nmap_max_rate),
        "--reason", "-oX", "-",
        *ips,
    ]


@dataclass
class CycleResult:
    ran: bool
    message: str
    checked: int = 0
    reachable: int = 0
    at: datetime | None = None


class MonitorService:
    def __init__(
        self,
        session_factory: sessionmaker,
        settings: Settings,
        executor_factory: Callable[[], NmapExecutor | None],
        gate: ActivityGate,
    ):
        self._sf = session_factory
        self._settings = settings
        self._executor_factory = executor_factory
        self._gate = gate
        self._cycle_lock = threading.Lock()
        self._cancel = threading.Event()
        self.last_cycle: CycleResult | None = None
        self.next_due: datetime | None = None
        self.paused_reason: str | None = None

    # ------------------------------------------------------------ startup / control

    def pause_on_startup(self) -> None:
        with self._sf() as s:
            cfg = settings_store.monitoring(s)
            if cfg.enabled:
                cfg.enabled = False
                settings_store.save(s, "monitoring", cfg, SYSTEM_ACTOR)
                audit.record(s, SYSTEM_ACTOR, "monitoring.paused", "success", None, {"reason": "application start"})
                self.paused_reason = "Paused automatically when SPECTR started. Resume it to continue checks."
            s.commit()

    def cancel_running(self) -> None:
        self._cancel.set()

    # ------------------------------------------------------------ scheduling

    def tick(self, now: datetime | None = None) -> CycleResult | None:
        """Called by the background worker. Runs a cycle if enabled and due."""
        now = now or utcnow()
        with self._sf() as s:
            cfg = settings_store.monitoring(s)
        if not cfg.enabled:
            self.next_due = None
            return None
        if self.next_due is None:
            self.next_due = now
        if now < self.next_due:
            return None
        result = self.run_cycle(now)
        self.next_due = now + timedelta(seconds=cfg.interval_seconds)
        return result

    def run_cycle(self, now: datetime | None = None) -> CycleResult:
        if not self._cycle_lock.acquire(blocking=False):
            return CycleResult(False, "A monitoring check is already running.")
        try:
            result = self._run_cycle(now or utcnow())
        finally:
            self._cycle_lock.release()
        self.last_cycle = result
        return result

    # ------------------------------------------------------------ the cycle

    def _run_cycle(self, now: datetime) -> CycleResult:
        with self._sf() as s:
            cfg = settings_store.monitoring(s)
            targets = self._eligible_targets(s, now)
            s.commit()
        if not targets:
            return CycleResult(False, "No monitored devices with an in-scope IP address.", at=now)

        if not self._gate.try_acquire("monitoring"):
            return CycleResult(False, "Skipped: a scan is running.", at=now)
        try:
            executor = self._executor_factory()
            if executor is None:
                return CycleResult(False, "Nmap was not found.", at=now)
            ips = sorted({ip for _, ip in targets})
            self._cancel = threading.Event()
            res = executor.run(
                build_monitor_args(ips, self._settings),
                timeout=self._settings.monitor_cycle_timeout_seconds,
                cancel=self._cancel,
                max_output=self._settings.max_output_bytes,
            )
        finally:
            self._gate.release("monitoring")

        parsed = parse_nmap_xml(res.stdout, allowed_ips=set(ips))
        if res.cancelled or res.timed_out or res.truncated or res.returncode not in (0, None) or not parsed.complete:
            # The check itself failed: say nothing about the devices.
            why = "cancelled" if res.cancelled else "timed out" if res.timed_out else "failed"
            log.warning("monitoring cycle %s (rc=%s)", why, res.returncode)
            return CycleResult(False, f"Check {why}; no results recorded.", at=now)

        up = {h.ip: h for h in parsed.hosts if h.state == "up"}
        reachable = 0
        with self._sf() as s:
            for target_id, ip in targets:
                t = s.get(MonitorTarget, target_id)
                if t is None:  # removed meanwhile
                    continue
                device = s.get(Device, t.device_id)
                host = up.get(ip)
                t.last_checked_at = now
                t.last_ip = ip
                if host is not None and host.mac and device.mac and host.mac != device.mac:
                    t.last_state = IDENTITY_MISMATCH
                    t.last_rtt_ms = None
                    continue
                if host is not None:
                    reachable += 1
                    t.consecutive_failures = 0
                    t.last_state = REACHABLE
                    t.last_rtt_ms = host.rtt_ms
                    device.last_seen = max(device.last_seen, now)
                    s.add(MetricSample(device_id=device.id, metric="reachable", value=1.0, sampled_at=now, source=SOURCE))
                    if host.rtt_ms is not None:
                        s.add(MetricSample(device_id=device.id, metric="rtt_ms", value=host.rtt_ms, sampled_at=now, source=SOURCE))
                else:
                    t.consecutive_failures += 1
                    t.last_rtt_ms = None
                    t.last_state = UNREACHABLE if t.consecutive_failures >= cfg.failure_threshold else NOT_RESPONDING
                    s.add(MetricSample(device_id=device.id, metric="reachable", value=0.0, sampled_at=now, source=SOURCE))
            s.commit()
        return CycleResult(True, "Check completed.", checked=len(targets), reachable=reachable, at=now)

    def _eligible_targets(self, s: Session, now: datetime) -> list[tuple[int, str]]:
        rows = s.execute(
            select(MonitorTarget, Device).join(Device, Device.id == MonitorTarget.device_id).order_by(MonitorTarget.id)
        ).all()
        out: list[tuple[int, str]] = []
        for t, d in rows[: self._settings.monitor_max_targets]:
            if not d.last_ip:
                t.last_state, t.last_checked_at = NO_IP, now
                continue
            net = ipaddress.ip_network(f"{d.last_ip}/32")
            if find_covering_scope(s, net) is None:
                t.last_state, t.last_checked_at = OUT_OF_SCOPE, now
                continue
            out.append((t.id, d.last_ip))
        return out


class BackgroundWorker:
    """One thread for periodic work: monitoring ticks and daily retention."""

    def __init__(self, sf: sessionmaker, monitor: MonitorService, poll_seconds: float = 5.0):
        self._sf = sf
        self._monitor = monitor
        self._poll = poll_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._next_retention: datetime | None = None
        self.last_retention: dict | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="spectr-worker", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 15.0) -> None:
        self._stop.set()
        self._monitor.cancel_running()
        if self._thread:
            self._thread.join(timeout)

    def run_retention(self, actor: str = SYSTEM_ACTOR) -> dict:
        with self._sf() as s:
            counts = apply_retention(s, settings_store.retention(s), utcnow())
            if any(counts.values()):
                audit.record(s, actor, "retention.applied", "success", None, counts)
            s.commit()
        self.last_retention = {"at": utcnow().isoformat(), "deleted": counts}
        return counts

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                now = utcnow()
                if self._next_retention is None or now >= self._next_retention:
                    self.run_retention()
                    self._next_retention = now + timedelta(hours=24)
                self._monitor.tick(now)
            except Exception:
                log.exception("background worker error")
            self._stop.wait(self._poll)
