from __future__ import annotations

import ipaddress
from datetime import datetime, UTC

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from spectr import audit
from spectr.config import Settings
from pydantic import Field

from spectr.db.models import Device, DeviceChange, DeviceObservation, ScanJob, ScanStatus, ScanType, Subnet
from spectr.discovery.interfaces import detect_interfaces
from spectr.discovery.nmap_runner import build_nmap_args, find_nmap
from spectr.scanning.manager import ScanBusy
from spectr.scope.service import ScopeError, find_covering_scope, normalize_cidr, require_authorized

from .deps import get_db, get_settings_dep
from .schemas import ChangeOut, OperatorRequest, ScanJobOut, Strict, ScanPage, ScanPreviewOut, ScanPreviewRequest, ScanStartRequest, ScopeRef
from .security import ApiError, require_session

router = APIRouter(prefix="/api/scans", dependencies=[Depends(require_session)], tags=["scans"])

MAC_NOTICE = (
    "MAC addresses and vendors are only reported when Nmap runs with raw-packet "
    "privileges on the same network segment as the target."
)


@router.post("/preview", response_model=ScanPreviewOut)
def preview(
    body: ScanPreviewRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    actor = audit.actor_name(None)
    try:
        net = normalize_cidr(body.target, settings)
        scope = require_authorized(db, net)
    except ScopeError as e:
        audit.record(db, actor, "scan.preview", "denied", body.target, {"code": e.code})
        db.commit()
        raise

    if body.scan_type == ScanType.SERVICE_LIGHT and not settings.enable_service_scan:
        raise ApiError(400, "service_scan_disabled", "Service checks are disabled. Enable them in configuration first.")

    warnings: list[str] = []
    ifaces = [i for i in detect_interfaces(settings.max_scan_addresses) if i.is_up]
    chosen = None
    if body.interface_name:
        chosen = next((i for i in ifaces if i.name == body.interface_name), None)
        if chosen is None:
            raise ApiError(400, "unknown_interface", "That interface was not found or is down.")
    else:
        chosen = next(
            (i for i in ifaces if net.overlaps(ipaddress.ip_network(i.network))), None
        )
    if chosen is None or not net.overlaps(ipaddress.ip_network(chosen.network)):
        warnings.append(
            "The target is not directly attached to the selected interface. Traffic will be routed, "
            "and MAC addresses will not be visible."
        )
    warnings.append(MAC_NOTICE)
    if not find_nmap(settings):
        warnings.append("Nmap was not found. The scan will fail until Nmap is installed.")

    args = build_nmap_args(net, body.scan_type, settings)
    token, claims = request.app.state.preview_signer.issue(
        cidr=str(net),
        scan_type=str(body.scan_type),
        scope_id=scope.id,
        interface_name=chosen.name if chosen else None,
        local_address=chosen.address if chosen else None,
        address_count=net.num_addresses,
        nmap_args=args,
    )
    return ScanPreviewOut(
        preview_token=token,
        expires_at=datetime.fromtimestamp(claims.exp, tz=UTC),
        target=str(net),
        address_count=net.num_addresses,
        scan_type=str(body.scan_type),
        interface_name=claims.interface_name,
        local_address=claims.local_address,
        scope=ScopeRef(id=scope.id, cidr=scope.cidr, label=scope.label),
        nmap_command=["nmap", *args],
        warnings=warnings,
        confirmation_instruction=f"To start, type the target exactly: {net}",
    )


@router.post("", response_model=ScanJobOut, status_code=202)
def start(
    body: ScanStartRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    actor = audit.actor_name(body.operator_label)
    try:
        claims = request.app.state.preview_signer.redeem(body.preview_token, body.confirmed_target)
        # Re-validate at start: settings or scopes may have changed since the preview.
        net = normalize_cidr(claims.cidr, settings)
        scope = require_authorized(db, net)
    except ScopeError as e:
        audit.record(db, actor, "scan.start", "denied", body.confirmed_target, {"code": e.code})
        db.commit()
        raise

    def create_job(s: Session) -> ScanJob:
        job = ScanJob(
            target_cidr=str(net),
            scope_id=scope.id,
            scan_type=claims.scan_type,
            status=ScanStatus.QUEUED,
            initiated_by=actor,
            interface_name=claims.interface_name,
            local_address=claims.local_address,
            address_count=claims.address_count,
            nmap_args=claims.nmap_args,
        )
        s.add(job)
        s.flush()
        audit.record(
            s, actor, "scan.start", "success", job.target_cidr,
            {"scan_id": job.id, "scan_type": job.scan_type, "scope_id": scope.id, "nmap_args": claims.nmap_args},
        )
        return job

    try:
        job_id = request.app.state.scan_manager.launch(create_job, claims.nmap_args, net)
    except ScanBusy as e:
        audit.record(db, actor, "scan.start", "denied", str(net), {"code": "scan_busy"})
        db.commit()
        raise ApiError(409, "scan_busy", str(e)) from None
    db.expire_all()
    return db.get(ScanJob, job_id)


class DiscoverRequest(Strict):
    interface: str | None = Field(default=None, max_length=300)  # "name|address" from /api/interfaces
    operator_label: str | None = Field(default=None, max_length=80)


@router.post("/discover", response_model=ScanJobOut, status_code=202)
def discover(
    body: DiscoverRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    """One-click host discovery of the network this computer is directly attached to.

    The attached network (narrowed to the /24 around this host when larger) is
    approved automatically and recorded in the audit log. Size limits, private-range
    rules and one-scan-at-a-time still apply. Ranges typed by hand still need
    explicit approval.
    """
    actor = audit.actor_name(body.operator_label)
    ifaces = [i for i in detect_interfaces(settings.max_scan_addresses) if i.is_up and i.proposed_target]
    if body.interface:
        ifaces = [i for i in ifaces if f"{i.name}|{i.address}" == body.interface]
    if not ifaces:
        raise ApiError(400, "no_local_network", "No connected private network was found on this computer.")
    iface = ifaces[0]
    try:
        net = normalize_cidr(iface.proposed_target, settings)
    except ScopeError as e:
        audit.record(db, actor, "scan.discover", "denied", iface.proposed_target, {"code": e.code})
        db.commit()
        raise
    if not net.overlaps(ipaddress.ip_network(iface.network)):  # defensive: must be the attached network
        raise ApiError(400, "not_attached", "That range is not directly attached to this computer.")

    scope = find_covering_scope(db, net)
    if scope is None:
        scope = Subnet(
            cidr=str(net), label=f"Local network ({iface.name})"[:120], approved_by=actor,
            notes="Added automatically by Discover devices: network directly attached to this computer.",
        )
        db.add(scope)
        db.flush()
        audit.record(db, actor, "scope.auto_local", "success", scope.cidr, {"scope_id": scope.id, "interface": iface.name})
        db.commit()

    args = build_nmap_args(net, ScanType.HOST_DISCOVERY, settings)
    scope_id = scope.id

    def create_job(s: Session) -> ScanJob:
        job = ScanJob(
            target_cidr=str(net), scope_id=scope_id, scan_type=str(ScanType.HOST_DISCOVERY), status=ScanStatus.QUEUED,
            initiated_by=actor, interface_name=iface.name, local_address=iface.address,
            address_count=net.num_addresses, nmap_args=args,
        )
        s.add(job)
        s.flush()
        audit.record(s, actor, "scan.start", "success", job.target_cidr,
                     {"scan_id": job.id, "scan_type": job.scan_type, "scope_id": scope_id, "via": "discover", "nmap_args": args})
        return job

    try:
        job_id = request.app.state.scan_manager.launch(create_job, args, net)
    except ScanBusy as e:
        raise ApiError(409, "scan_busy", str(e)) from None
    db.expire_all()
    return db.get(ScanJob, job_id)


@router.get("", response_model=ScanPage)
def list_scans(db: Session = Depends(get_db), limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    total = db.scalar(select(func.count(ScanJob.id)))
    items = db.scalars(select(ScanJob).order_by(ScanJob.id.desc()).limit(limit).offset(offset)).all()
    return ScanPage(total=total, limit=limit, offset=offset, items=items)


@router.get("/{scan_id}", response_model=ScanJobOut)
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    job = db.get(ScanJob, scan_id)
    if job is None:
        raise ApiError(404, "not_found", "Scan not found.")
    return job


@router.get("/{scan_id}/changes")
def scan_changes(scan_id: int, db: Session = Depends(get_db)) -> dict:
    """Compare a scan with the previous scan of the same range.

    Devices missing from this scan are "not seen", never "offline": they may be
    asleep, isolated, or have moved. The comparison is only offered when both
    scans finished with complete results.
    """
    job = db.get(ScanJob, scan_id)
    if job is None:
        raise ApiError(404, "not_found", "Scan not found.")
    prev = db.scalar(
        select(ScanJob)
        .where(ScanJob.target_cidr == job.target_cidr, ScanJob.id < job.id, ScanJob.status == ScanStatus.COMPLETED)
        .order_by(ScanJob.id.desc())
        .limit(1)
    )
    changes = db.scalars(select(DeviceChange).where(DeviceChange.scan_job_id == job.id).order_by(DeviceChange.id)).all()
    out: dict = {
        "scan_id": job.id,
        "previous_scan_id": prev.id if prev else None,
        "comparable": False,
        "reason": None,
        "field_changes": [ChangeOut.model_validate(c).model_dump() for c in changes if c.change_type != "first_seen"],
        "first_seen": [ChangeOut.model_validate(c).model_dump() for c in changes if c.change_type == "first_seen"],
        "new_since_previous": [],
        "not_seen_since_previous": [],
    }
    if prev is None:
        out["reason"] = "No earlier completed scan of this range."
        return out
    if not (job.results_complete and prev.results_complete):
        out["reason"] = "One of the scans has incomplete results, so missing devices cannot be compared."
        return out

    def seen(scan: ScanJob) -> set[int]:
        return set(db.scalars(select(DeviceObservation.device_id).where(DeviceObservation.scan_job_id == scan.id)))

    now_ids, prev_ids = seen(job), seen(prev)

    def describe(ids: set[int]) -> list[dict]:
        devices = db.scalars(select(Device).where(Device.id.in_(ids)).order_by(Device.last_ip)).all() if ids else []
        return [{"id": d.id, "label": d.display_name or d.hostname or d.last_ip, "ip": d.last_ip, "identity_basis": d.identity_basis} for d in devices]

    out["comparable"] = True
    out["new_since_previous"] = describe(now_ids - prev_ids)
    out["not_seen_since_previous"] = describe(prev_ids - now_ids)
    return out


@router.post("/{scan_id}/cancel", response_model=ScanJobOut)
def cancel(scan_id: int, body: OperatorRequest, request: Request, db: Session = Depends(get_db)):
    job = db.get(ScanJob, scan_id)
    if job is None:
        raise ApiError(404, "not_found", "Scan not found.")
    actor = audit.actor_name(body.operator_label)
    if not request.app.state.scan_manager.cancel(scan_id):
        raise ApiError(409, "not_running", "This scan is not running.")
    audit.record(db, actor, "scan.cancel", "success", job.target_cidr, {"scan_id": scan_id})
    db.commit()
    return job
