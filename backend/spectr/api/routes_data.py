from __future__ import annotations

import json
from typing import Literal

from fastapi import APIRouter, Depends, Request, Response
from pydantic import Field

from spectr import audit, settings_store
from spectr.db.base import utcnow
from spectr.maintenance import data as data_service
from spectr.maintenance.data import EXPORT_SECTIONS, DataError

from .deps import get_db
from .schemas import Strict
from .security import ApiError, require_session

router = APIRouter(prefix="/api", dependencies=[Depends(require_session)], tags=["data"])

ERASE_PHRASE = "ERASE INVENTORY"


class RetentionRequest(Strict):
    policy: settings_store.RetentionPolicy
    operator_label: str | None = Field(default=None, max_length=80)


class ExportRequest(Strict):
    format: Literal["json", "csv"] = "json"
    sections: list[Literal[EXPORT_SECTIONS]] = Field(default_factory=lambda: ["devices"], min_length=1)  # type: ignore[valid-type]
    acknowledge_sensitive: bool
    operator_label: str | None = Field(default=None, max_length=80)


class EraseRequest(Strict):
    confirm: str = Field(max_length=40)
    operator_label: str | None = Field(default=None, max_length=80)


class DeleteDeviceRequest(Strict):
    confirm_device_id: int
    operator_label: str | None = Field(default=None, max_length=80)


class MergeRequest(Strict):
    into_device_id: int
    operator_label: str | None = Field(default=None, max_length=80)


def _data_error(e: DataError) -> ApiError:
    return ApiError(404 if e.code == "not_found" else 400, e.code, e.message)


@router.get("/data/retention")
def get_retention(request: Request, db=Depends(get_db)):
    return {
        "policy": settings_store.retention(db).model_dump(),
        "last_run": request.app.state.worker.last_retention,
        "notes": "Retention runs at startup and every 24 hours. Approved scopes and settings are never deleted. "
        "The audit log is kept for at least 90 days.",
    }


@router.post("/data/retention")
def set_retention(body: RetentionRequest, request: Request, db=Depends(get_db)):
    actor = audit.actor_name(body.operator_label)
    settings_store.save(db, "retention", body.policy, actor)
    audit.record(db, actor, "retention.configure", "success", None, body.policy.model_dump())
    db.commit()
    return get_retention(request, db)


@router.post("/data/retention/run")
def run_retention(request: Request):
    counts = request.app.state.worker.run_retention(actor=audit.actor_name(None))
    return {"deleted": counts}


@router.post("/data/export")
def export(body: ExportRequest, db=Depends(get_db)):
    if not body.acknowledge_sensitive:
        raise ApiError(400, "acknowledgement_required", "Confirm that you understand the export contains sensitive network details.")
    actor = audit.actor_name(body.operator_label)
    now = utcnow()
    stamp = now.strftime("%Y%m%d-%H%M%S")
    if body.format == "csv":
        if body.sections != ["devices"]:
            raise ApiError(400, "csv_devices_only", "CSV export supports the device list only. Use JSON for other sections.")
        content, media, name = data_service.export_devices_csv(db), "text/csv; charset=utf-8", f"spectr-devices-{stamp}.csv"
    else:
        payload = data_service.export_json(db, list(body.sections), now)
        content, media, name = json.dumps(payload, indent=2), "application/json", f"spectr-export-{stamp}.json"
    audit.record(db, actor, "data.export", "success", None, {"format": body.format, "sections": list(body.sections), "bytes": len(content)})
    db.commit()
    return Response(content, media_type=media, headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.post("/data/erase")
def erase(body: EraseRequest, request: Request, db=Depends(get_db)):
    actor = audit.actor_name(body.operator_label)
    if body.confirm != ERASE_PHRASE:
        raise ApiError(400, "confirmation_mismatch", f"Type {ERASE_PHRASE} to confirm.")
    if request.app.state.scan_manager.current_job_id is not None:
        raise ApiError(409, "scan_busy", "Stop the running scan before erasing data.")
    counts = data_service.erase_inventory(db)
    audit.record(db, actor, "data.erase", "success", None, counts)
    db.commit()
    return {"deleted": counts}


@router.post("/devices/{device_id}/delete")
def delete_device(device_id: int, body: DeleteDeviceRequest, db=Depends(get_db)):
    if body.confirm_device_id != device_id:
        raise ApiError(400, "confirmation_mismatch", "Confirmation does not match this device.")
    try:
        d = data_service.delete_device(db, device_id)
    except DataError as e:
        raise _data_error(e) from None
    audit.record(db, audit.actor_name(body.operator_label), "device.delete", "success", d.last_ip, {"device_id": device_id})
    db.commit()
    return {"deleted": device_id}


@router.post("/devices/{device_id}/merge")
def merge(device_id: int, body: MergeRequest, db=Depends(get_db)):
    try:
        dst = data_service.merge_devices(db, device_id, body.into_device_id, utcnow())
    except DataError as e:
        db.rollback()
        raise _data_error(e) from None
    audit.record(
        db, audit.actor_name(body.operator_label), "device.merge", "success", dst.last_ip,
        {"merged_device_id": device_id, "into_device_id": dst.id},
    )
    db.commit()
    return {"device_id": dst.id}
