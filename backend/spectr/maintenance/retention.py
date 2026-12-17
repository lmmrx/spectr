"""Retention: delete old local records. Never touches approved scopes or settings."""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import delete
from sqlalchemy.orm import Session

from spectr.db.models import (
    ACTIVE_SCAN_STATUSES,
    AuditEvent,
    Device,
    DeviceChange,
    DeviceObservation,
    MetricSample,
    ScanJob,
)
from spectr.settings_store import RetentionPolicy


def apply_retention(session: Session, policy: RetentionPolicy, now: datetime) -> dict[str, int]:
    def cutoff(days: int | None) -> datetime | None:
        return now - timedelta(days=days) if days else None

    counts: dict[str, int] = {}

    def run(name: str, stmt) -> None:
        counts[name] = session.execute(stmt).rowcount or 0

    if c := cutoff(policy.stale_devices_days):
        # ON DELETE CASCADE removes observations, IP history, metrics, changes, edges, monitor targets.
        run("devices", delete(Device).where(Device.last_seen < c))
    if c := cutoff(policy.observations_days):
        run("observations", delete(DeviceObservation).where(DeviceObservation.observed_at < c))
    if c := cutoff(policy.metrics_days):
        run("metric_samples", delete(MetricSample).where(MetricSample.sampled_at < c))
    if c := cutoff(policy.changes_days):
        run("device_changes", delete(DeviceChange).where(DeviceChange.changed_at < c))
    if c := cutoff(policy.scan_jobs_days):
        run(
            "scan_jobs",
            delete(ScanJob).where(ScanJob.requested_at < c, ScanJob.status.not_in(ACTIVE_SCAN_STATUSES)),
        )
    if policy.audit_days and (c := cutoff(max(policy.audit_days, 90))):
        run("audit_events", delete(AuditEvent).where(AuditEvent.occurred_at < c))
    return counts
