from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from spectr.db.models import AuditEvent, Device, DeviceChange, DeviceObservation, MonitorTarget
from spectr.inventory.service import identity_note

from pydantic import Field

from spectr import audit
from spectr.config import Settings
from spectr.inventory.classify import DEVICE_TYPES
from spectr.inventory.service import apply_classification

from .deps import get_db, get_settings_dep
from .routes_sites import device_location
from .schemas import (
    AuditPage,
    ChangeOut,
    ChangePage,
    DeviceDetailOut,
    DeviceOut,
    DevicePage,
    IPObservationOut,
    ObservationOut,
    Strict,
)
from .security import ApiError, require_session

router = APIRouter(prefix="/api", dependencies=[Depends(require_session)], tags=["inventory"])


@router.get("/devices", response_model=DevicePage)
def list_devices(
    db: Session = Depends(get_db),
    q: str | None = Query(None, max_length=100),
    device_class: str | None = Query(None, max_length=32, pattern=r"^[a-z_]+$"),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    stmt = select(Device)
    if device_class:
        stmt = stmt.where(Device.device_class == device_class)
    if q:
        # autoescape treats % and _ literally, so a search for "esp_" matches "esp_a1b2" and nothing else.
        cols = (Device.hostname, Device.display_name, Device.last_ip, Device.mac, Device.vendor)
        stmt = stmt.where(or_(*(c.icontains(q, autoescape=True) for c in cols)))
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    items = db.scalars(stmt.order_by(Device.last_seen.desc()).limit(limit).offset(offset)).all()
    return DevicePage(total=total, limit=limit, offset=offset, items=items)


@router.get("/devices/{device_id}", response_model=DeviceDetailOut)
def device_detail(device_id: int, db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep)):
    d = db.get(Device, device_id)
    if d is None:
        raise ApiError(404, "not_found", "Device not found.")
    obs = db.scalars(
        select(DeviceObservation)
        .where(DeviceObservation.device_id == d.id)
        .order_by(DeviceObservation.observed_at.desc())
        .limit(100)
    ).all()
    n_obs = db.scalar(select(func.count(DeviceObservation.id)).where(DeviceObservation.device_id == d.id))
    base = DeviceOut.model_validate(d).model_dump()
    return DeviceDetailOut(
        **base,
        identity_note=identity_note(d),
        why_listed=(
            f"Listed because it answered Nmap host discovery in {n_obs} scan observation(s). "
            "Each observation below is the evidence. Not answering a later scan does not mean it is offline."
        ),
        ip_history=[IPObservationOut.model_validate(i) for i in d.ip_history],
        observations=[ObservationOut.model_validate(o) for o in obs],
        changes=[
            ChangeOut.model_validate(c)
            for c in db.scalars(
                select(DeviceChange).where(DeviceChange.device_id == d.id).order_by(DeviceChange.changed_at.desc()).limit(100)
            )
        ],
        monitored=db.scalar(select(MonitorTarget.id).where(MonitorTarget.device_id == d.id)) is not None,
        location=device_location(db, settings, d.id),
    )


@router.get("/device-types")
def device_types() -> list[dict]:
    return [{"key": k, "label": v} for k, v in DEVICE_TYPES.items()]


class SetTypeRequest(Strict):
    device_class: str = Field(max_length=32)  # a DEVICE_TYPES key, or "auto" to go back to automatic
    operator_label: str | None = Field(default=None, max_length=80)


@router.post("/devices/{device_id}/type", response_model=DeviceOut)
def set_device_type(device_id: int, body: SetTypeRequest, db: Session = Depends(get_db)):
    d = db.get(Device, device_id)
    if d is None:
        raise ApiError(404, "not_found", "Device not found.")
    actor = audit.actor_name(body.operator_label)
    old = d.device_class
    if body.device_class == "auto":
        d.class_source = "auto"
        latest = d.observations[-1] if d.observations else None
        apply_classification(d, {s["port"] for s in (latest.services if latest else []) if s.get("state") == "open"})
    elif body.device_class in DEVICE_TYPES:
        d.device_class, d.class_confidence, d.class_source = body.device_class, 1.0, "manual"
        d.class_reason = f"Set by {actor}"[:300]
    else:
        raise ApiError(400, "bad_type", "Unknown device type.")
    audit.record(db, actor, "device.set_type", "success", d.last_ip,
                 {"device_id": d.id, "from": old, "to": d.device_class, "source": d.class_source})
    db.commit()
    return d


@router.get("/changes", response_model=ChangePage)
def list_changes(
    db: Session = Depends(get_db),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    include_first_seen: bool = True,
):
    stmt = select(DeviceChange)
    if not include_first_seen:
        stmt = stmt.where(DeviceChange.change_type != "first_seen")
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    items = db.scalars(stmt.order_by(DeviceChange.changed_at.desc(), DeviceChange.id.desc()).limit(limit).offset(offset)).all()
    return ChangePage(total=total, limit=limit, offset=offset, items=items)


@router.get("/audit", response_model=AuditPage)
def list_audit(
    db: Session = Depends(get_db),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    action: str | None = Query(None, max_length=64, pattern=r"^[a-z_.]+$"),
    outcome: str | None = Query(None, pattern=r"^(success|denied|error)$"),
):
    stmt = select(AuditEvent)
    if action:
        stmt = stmt.where(AuditEvent.action.startswith(action, autoescape=True))
    if outcome:
        stmt = stmt.where(AuditEvent.outcome == outcome)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    items = db.scalars(stmt.order_by(AuditEvent.id.desc()).limit(limit).offset(offset)).all()
    return AuditPage(total=total, limit=limit, offset=offset, items=items)
