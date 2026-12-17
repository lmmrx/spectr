"""Scan job manager: one bounded worker, cancellation, timeouts, recovery."""

from __future__ import annotations

import ipaddress
import logging
import threading
import uuid
from collections.abc import Callable

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from spectr import audit
from spectr.config import Settings
from spectr.db.base import utcnow
from spectr.db.models import ACTIVE_SCAN_STATUSES, ScanJob, ScanStatus
from spectr.discovery import interfaces
from spectr.discovery.nmap_parser import parse_nmap_xml
from spectr.discovery.nmap_runner import NmapExecutor
from spectr.inventory.service import record_scan_results

from .gate import ActivityGate

log = logging.getLogger(__name__)
SYSTEM_ACTOR = "spectr-system"


class ScanBusy(RuntimeError):
    pass


class ScanManager:
    """Runs at most one scan at a time in a background thread."""

    def __init__(
        self,
        session_factory: sessionmaker,
        settings: Settings,
        executor_factory: Callable[[], NmapExecutor | None],
        gate: ActivityGate | None = None,
    ):
        self._gate = gate or ActivityGate()
        self._sf = session_factory
        self._settings = settings
        self._executor_factory = executor_factory
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._cancel = threading.Event()
        self._job_id: int | None = None
        self._shutting_down = False

    # ------------------------------------------------------------------ public

    def recover_interrupted(self) -> int:
        """Mark jobs left active by a crash or forced stop as interrupted."""
        with self._sf() as s:
            stale = list(s.scalars(select(ScanJob).where(ScanJob.status.in_(ACTIVE_SCAN_STATUSES))))
            for job in stale:
                job.status = ScanStatus.INTERRUPTED
                job.results_complete = False
                job.finished_at = job.finished_at or utcnow()
                job.message = "The application stopped before this scan finished. Results are incomplete."
                audit.record(s, SYSTEM_ACTOR, "scan.interrupted", "error", job.target_cidr, {"scan_id": job.id})
            s.commit()
            return len(stale)

    @property
    def current_job_id(self) -> int | None:
        return self._job_id

    def launch(
        self, create_job: Callable[[Session], ScanJob], args: list[str], target: ipaddress.IPv4Network
    ) -> int:
        """Create the job row and start it, or raise ScanBusy. Atomic w.r.t. other launches."""
        with self._lock:
            if self._shutting_down:
                raise ScanBusy("The application is shutting down.")
            if self._thread is not None and self._thread.is_alive():
                raise ScanBusy("A scan is already running. Wait for it to finish or cancel it.")
            if not self._gate.try_acquire("scan"):
                what = {"monitoring": "A monitoring check", "integration": "An integration check"}.get(self._gate.holder or "", "Another network task")
                raise ScanBusy(f"{what} is in progress. Try again in a few seconds.")
            try:
                with self._sf() as s:
                    active = s.scalar(select(ScanJob.id).where(ScanJob.status.in_(ACTIVE_SCAN_STATUSES)).limit(1))
                    if active is not None:
                        raise ScanBusy("A scan is already recorded as active.")
                    job = create_job(s)
                    s.commit()
                    job_id = job.id
            except BaseException:
                self._gate.release("scan")
                raise
            self._cancel = threading.Event()
            self._job_id = job_id
            self._thread = threading.Thread(
                target=self._run, args=(job_id, list(args), target, self._cancel), name=f"scan-{job_id}", daemon=True
            )
            try:
                self._thread.start()
            except RuntimeError:  # could not start a thread: never leave the gate locked or the job "queued"
                self._gate.release("scan")
                self._job_id = None
                self._finish(job_id, ScanStatus.FAILED, "Could not start the scan worker.", [], None, False)
                raise ScanBusy("Could not start the scan. Try again.") from None
            return job_id

    def cancel(self, job_id: int) -> bool:
        with self._lock:
            if self._job_id != job_id or self._thread is None or not self._thread.is_alive():
                return False
            self._cancel.set()
            return True

    def wait(self, timeout: float | None = None) -> bool:
        t = self._thread
        if t is None:
            return True
        t.join(timeout)
        return not t.is_alive()

    def shutdown(self, timeout: float = 15.0) -> None:
        with self._lock:
            self._shutting_down = True
            self._cancel.set()
        self.wait(timeout)

    # ------------------------------------------------------------------ worker

    def _run(self, job_id: int, args: list[str], target: ipaddress.IPv4Network, cancel: threading.Event) -> None:
        try:
            with self._sf() as s:
                job = s.get(ScanJob, job_id)
                job.status = ScanStatus.RUNNING
                job.started_at = utcnow()
                s.commit()

            executor = self._executor_factory()
            if executor is None:
                self._finish(job_id, ScanStatus.FAILED, "Nmap was not found. Install Nmap and restart SPECTR.", [], None, False)
                return

            res = executor.run(
                args, timeout=self._settings.scan_timeout_seconds, cancel=cancel, max_output=self._settings.max_output_bytes
            )
            parsed = parse_nmap_xml(res.stdout, target)

            if res.cancelled:
                status = ScanStatus.CANCELLED
                msg = (
                    "Stopped because the application shut down."
                    if self._shutting_down
                    else "Cancelled by operator."
                )
            elif res.timed_out:
                status = ScanStatus.TIMED_OUT
                msg = f"Stopped after the {self._settings.scan_timeout_seconds}s time limit."
            elif res.truncated:
                status = ScanStatus.FAILED
                msg = "Nmap output exceeded the size limit; scan stopped."
            elif res.returncode not in (0, None):
                status = ScanStatus.FAILED
                msg = f"Nmap exited with code {res.returncode}."
                if res.stderr_tail:
                    log.warning("nmap stderr for scan %s: %s", job_id, res.stderr_tail)
            elif not parsed.complete:
                status = ScanStatus.FAILED
                msg = " ".join(parsed.errors) or "Nmap output was incomplete."
            else:
                status = ScanStatus.COMPLETED
                msg = None

            complete = status == ScanStatus.COMPLETED and parsed.complete
            if not complete and parsed.hosts:
                msg = f"{msg} Partial results saved." if msg else "Partial results saved."
            self._finish(job_id, status, msg, parsed.hosts, parsed.nmap_version, complete)
        except Exception:
            error_id = uuid.uuid4().hex[:12]
            log.exception("scan %s failed (error id %s)", job_id, error_id)
            try:
                self._finish(job_id, ScanStatus.FAILED, f"Internal error (error id {error_id}). See the local log.", [], None, False)
            except Exception:
                log.exception("could not record failure for scan %s", job_id)
        finally:
            with self._lock:
                if self._job_id == job_id:
                    self._job_id = None
            self._gate.release("scan")

    def _finish(self, job_id, status, message, hosts, nmap_version, complete) -> None:
        with self._sf() as s:
            job = s.get(ScanJob, job_id)
            now = utcnow()
            gateways = interfaces.default_gateways() if hosts else set()
            recorded = record_scan_results(s, job, hosts, now, gateways) if hosts else 0
            job.status = status
            job.results_complete = complete
            job.finished_at = now
            job.hosts_seen = recorded
            job.message = message[:500] if message else None
            job.nmap_version = nmap_version
            audit.record(
                s,
                SYSTEM_ACTOR,
                "scan.finished",
                "success" if status == ScanStatus.COMPLETED else "error",
                job.target_cidr,
                {"scan_id": job_id, "status": str(status), "hosts_seen": recorded, "results_complete": complete},
            )
            s.commit()
