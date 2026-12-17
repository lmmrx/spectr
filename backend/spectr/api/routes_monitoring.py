from __future__ import annotations

import ipaddress
from datetime import timedelta

from fastapi import APIRouter, Depends, Query, Request
from pydantic import Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from spectr import audit, settings_store
from spectr.config import Settings
from spectr.db.base import utcnow
from spectr.db.models import Device, MetricSample, MonitorTarget
from spectr.scope.service import find_covering_scope

from .deps import get_db, get_settings_dep
from .schemas import Strict
from .security import ApiError, require_session

router = APIRouter(prefix="/api", dependencies=[Depends(require_session)], tags=["monitoring"])

ENABLE_PHRASE = "ENABLE"


class MonitorConfigRequest(Strict):
    enabled: bool
    interval_seconds: int = Field(ge=60, le=86400)
    failure_threshold: int = Field(ge=1, le=20)
    confirm: str | None = Field(default=None, max_length=20)
    operator_label: str | None = Field(default=None, max_length=80)


class TargetRequest(Strict):
    device_id: int
    operator_label: str | None = Field(default=None, max_length=80)


def _status(request: Request, db: Session, settings: Settings) -> dict:
    svc = request.app.state.monitor
    cfg = settings_store.monitoring(db)
    rows = db.execute(
        select(MonitorTarget, Device).join(Device, Device.id == MonitorTarget.device_id).order_by(MonitorTarget.id)
    ).all()
    targets = []
    for t, d in rows:
        in_scope = bool(d.last_ip) and find_covering_scope(db, ipaddress.ip_network(f"{d.last_ip}/32")) is not None
        targets.append({
            "device_id": d.id,
            "label": d.display_name or d.hostname or d.last_ip or f"Device {d.id}",
            "ip": d.last_ip,
            "identity_basis": d.identity_basis,
            "in_scope": in_scope,
            "state": t.last_state,
            "consecutive_failures": t.consecutive_failures,
            "last_rtt_ms": t.last_rtt_ms,
            "last_checked_at": t.last_checked_at,
            "added_by": t.added_by,
            "added_at": t.added_at,
        })
    last = svc.last_cycle
    return {
        **cfg.model_dump(),
        "paused_reason": svc.paused_reason,
        "next_check_at": svc.next_due if cfg.enabled else None,
        "last_cycle": None if last is None else {
            "ran": last.ran, "message": last.message, "checked": last.checked, "reachable": last.reachable, "at": last.at,
        },
        "limits": {"max_targets": settings.monitor_max_targets, "min_interval_seconds": 60},
        "enable_phrase": ENABLE_PHRASE,
        "targets": targets,
    }


@router.get("/monitoring")
def get_monitoring(request: Request, db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep)):
    return _status(request, db, settings)


@router.post("/monitoring/config")
def set_monitoring(
    body: MonitorConfigRequest, request: Request, db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep)
):
    actor = audit.actor_name(body.operator_label)
    current = settings_store.monitoring(db)
    if body.enabled and not current.enabled and body.confirm != ENABLE_PHRASE:
        audit.record(db, actor, "monitoring.enable", "denied", None, {"code": "confirmation_required"})
        db.commit()
        raise ApiError(400, "confirmation_required", f"Type {ENABLE_PHRASE} to turn on scheduled checks.")
    new = settings_store.MonitoringConfig(
        enabled=body.enabled, interval_seconds=body.interval_seconds, failure_threshold=body.failure_threshold
    )
    settings_store.save(db, "monitoring", new, actor)
    action = "monitoring.enable" if body.enabled and not current.enabled else "monitoring.pause" if current.enabled and not body.enabled else "monitoring.configure"
    audit.record(db, actor, action, "success", None, new.model_dump())
    db.commit()
    svc = request.app.state.monitor
    svc.next_due = None
    if body.enabled:
        svc.paused_reason = None
    return _status(request, db, settings)


@router.post("/monitoring/targets", status_code=201)
def add_target(body: TargetRequest, request: Request, db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep)):
    d = db.get(Device, body.device_id)
    if d is None:
        raise ApiError(404, "not_found", "Device not found.")
    if db.scalar(select(MonitorTarget).where(MonitorTarget.device_id == d.id)):
        raise ApiError(409, "already_monitored", "This device is already monitored.")
    count = db.scalar(select(func.count(MonitorTarget.id)))
    if count >= settings.monitor_max_targets:
        raise ApiError(409, "too_many_targets", f"At most {settings.monitor_max_targets} devices can be monitored.")
    if not d.last_ip or find_covering_scope(db, ipaddress.ip_network(f"{d.last_ip}/32")) is None:
        raise ApiError(400, "not_approved", "This device's IP is not inside an approved scope.")
    actor = audit.actor_name(body.operator_label)
    db.add(MonitorTarget(device_id=d.id, added_by=actor))
    audit.record(db, actor, "monitoring.target_add", "success", d.last_ip, {"device_id": d.id})
    db.commit()
    return _status(request, db, settings)


@router.post("/monitoring/targets/{device_id}/remove")
def remove_target(device_id: int, request: Request, db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep)):
    t = db.scalar(select(MonitorTarget).where(MonitorTarget.device_id == device_id))
    if t is None:
        raise ApiError(404, "not_found", "This device is not monitored.")
    db.delete(t)
    audit.record(db, audit.actor_name(None), "monitoring.target_remove", "success", None, {"device_id": device_id})
    db.commit()
    return _status(request, db, settings)


@router.post("/monitoring/check-now")
def check_now(request: Request, db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep)):
    """One immediate check of the monitored devices, started by the operator."""
    audit.record(db, audit.actor_name(None), "monitoring.check_now", "success", None, {})
    db.commit()
    result = request.app.state.monitor.run_cycle()
    db.expire_all()
    out = _status(request, db, settings)
    out["check_result"] = {"ran": result.ran, "message": result.message, "checked": result.checked, "reachable": result.reachable}
    return out


@router.get("/devices/{device_id}/metrics")
def device_metrics(device_id: int, db: Session = Depends(get_db), hours: int = Query(24, ge=1, le=24 * 90)):
    if db.get(Device, device_id) is None:
        raise ApiError(404, "not_found", "Device not found.")
    since = utcnow() - timedelta(hours=hours)
    rows = db.scalars(
        select(MetricSample)
        .where(MetricSample.device_id == device_id, MetricSample.sampled_at >= since)
        .order_by(MetricSample.sampled_at)
        .limit(20000)
    ).all()
    by_time: dict = {}
    for r in rows:
        point = by_time.setdefault(r.sampled_at, {"at": r.sampled_at, "reachable": None, "rtt_ms": None})
        point[r.metric] = r.value
    t = db.scalar(select(MonitorTarget).where(MonitorTarget.device_id == device_id))
    return {
        "hours": hours,
        "monitored": t is not None,
        "state": t.last_state if t else None,
        "points": list(by_time.values()),
    }
