"""Operator-changeable settings stored in the database, validated with Pydantic."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from spectr.db.base import utcnow
from spectr.db.models import AppSetting


class RetentionPolicy(BaseModel):
    """Days to keep each kind of record. ``None`` keeps it forever."""

    model_config = ConfigDict(extra="forbid")
    observations_days: int | None = Field(180, ge=1, le=3650)
    metrics_days: int | None = Field(30, ge=1, le=3650)
    changes_days: int | None = Field(365, ge=1, le=3650)
    scan_jobs_days: int | None = Field(365, ge=1, le=3650)
    # Devices not seen for this long are deleted with all their records (guest privacy).
    stale_devices_days: int | None = Field(90, ge=1, le=3650)
    # The audit log is kept for at least 90 days.
    audit_days: int | None = Field(365, ge=90, le=3650)


class MonitoringConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = False
    interval_seconds: int = Field(300, ge=60, le=86400)
    failure_threshold: int = Field(3, ge=1, le=20)


def load(session: Session, key: str, model: type[BaseModel]) -> BaseModel:
    row = session.get(AppSetting, key)
    if row is None:
        return model()
    try:
        return model.model_validate(row.value)
    except ValueError:
        return model()  # corrupt row: fall back to safe defaults


def save(session: Session, key: str, value: BaseModel, actor: str) -> None:
    row = session.get(AppSetting, key)
    data = value.model_dump()
    if row is None:
        session.add(AppSetting(key=key, value=data, updated_by=actor, updated_at=utcnow()))
    else:
        row.value = data
        row.updated_by = actor
        row.updated_at = utcnow()


def retention(session: Session) -> RetentionPolicy:
    return load(session, "retention", RetentionPolicy)  # type: ignore[return-value]


def monitoring(session: Session) -> MonitoringConfig:
    return load(session, "monitoring", MonitoringConfig)  # type: ignore[return-value]
