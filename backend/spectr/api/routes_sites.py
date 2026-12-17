"""Buildings, floors, layouts and manually documented locations.

* Fixed devices (not roaming, not unidentified) are placed by an operator on a
  floor, optionally at a position inside a room of the building's 3D layout.
* A client's floor is only *estimated*: the documented floor of the AP a
  controller currently reports it associated with (fresh, non-contradicted
  controller evidence). It is never inferred from IP address or signal strength.
"""

from __future__ import annotations

import json
from datetime import timedelta

from fastapi import APIRouter, Depends
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from spectr import audit
from spectr.config import Settings
from spectr.db.base import utcnow
from spectr.db.models import Building, Device, Floor, LocationAssignment, TopologyEdge, VerificationState
from spectr.discovery.sanitize import clean_text
from spectr.sites.layout import LayoutError, apartment_template, home_template, map_floors, open_plan
from spectr.sites.layout import validate as validate_layout
from spectr.sites.scene import build_scene, effective_layout, placement_refusal, position_problem, scanner_ips
from spectr.topology.service import assess_edge

from .deps import get_db, get_settings_dep
from .schemas import Strict
from .security import ApiError, require_session

router = APIRouter(prefix="/api/sites", dependencies=[Depends(require_session)], tags=["sites"])

ESTIMATE_NOTE = ("Estimated from the documented floor of the access point the controller reports this client on. "
                 "Not a guaranteed physical location.")


class BuildingCreate(Strict):
    name: str = Field(min_length=1, max_length=120)
    floors: int = Field(5, ge=1, le=60)
    lowest_level: int = Field(1, ge=-5, le=1)
    notes: str | None = Field(default=None, max_length=1000)
    operator_label: str | None = Field(default=None, max_length=80)


class FloorUpdate(Strict):
    name: str = Field(min_length=1, max_length=120)
    notes: str | None = Field(default=None, max_length=1000)
    operator_label: str | None = Field(default=None, max_length=80)


class AssignBody(Strict):
    device_id: int
    floor_id: int
    room: str | None = Field(default=None, max_length=64)  # a room id in the building's layout
    x: float | None = Field(default=None, ge=-1000, le=1000)
    z: float | None = Field(default=None, ge=-1000, le=1000)
    tentative: bool = False
    notes: str | None = Field(default=None, max_length=500)
    operator_label: str | None = Field(default=None, max_length=80)


class LayoutBody(Strict):
    layout: dict
    force: bool = False  # unplace devices whose room or position no longer exists
    operator_label: str | None = Field(default=None, max_length=80)


class TemplateBody(Strict):
    template: str = Field(pattern=r"^(home|apartment|open_plan)$")
    force: bool = False
    operator_label: str | None = Field(default=None, max_length=80)


class UnassignBody(Strict):
    device_id: int
    operator_label: str | None = Field(default=None, max_length=80)


class OperatorBody(Strict):
    operator_label: str | None = Field(default=None, max_length=80)


def _label(d: Device) -> str:
    return d.display_name or d.hostname or d.last_ip or f"Device {d.id}"


def client_estimates(db: Session, settings: Settings) -> dict[int, dict]:
    """{client_device_id: {floor_id, ap_device_id, observed_at}} from fresh controller associations."""
    stale = timedelta(hours=settings.topology_stale_after_hours)
    now = utcnow()
    floor_of = {a.device_id: a.floor_id for a in db.scalars(select(LocationAssignment))}
    best: dict[int, dict] = {}
    for edge in db.scalars(select(TopologyEdge).where(TopologyEdge.relationship_type == "wireless_association")):
        a = assess_edge(edge, now, stale)
        if a is None or a.verification_state != VerificationState.VERIFIED or a.evidence_source != "controller":
            continue
        floor_id = floor_of.get(edge.source_device_id)
        if floor_id is None:
            continue
        prev = best.get(edge.target_device_id)
        if prev is None or a.observed_at > prev["observed_at"]:
            best[edge.target_device_id] = {"floor_id": floor_id, "ap_device_id": edge.source_device_id, "observed_at": a.observed_at}
    return best


@router.get("")
def list_sites(db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep)) -> dict:
    assignments = {a.device_id: a for a in db.scalars(select(LocationAssignment))}
    devices = {d.id: d for d in db.scalars(select(Device).where(Device.id.in_(set(assignments) or {-1})))}
    estimates = client_estimates(db, settings)
    clients = {d.id: d for d in db.scalars(select(Device).where(Device.id.in_(set(estimates) or {-1})))}
    out = []
    for b in db.scalars(select(Building).order_by(Building.name)):
        floors = []
        for f in sorted(b.floors, key=lambda x: x.level, reverse=True):
            infra = [
                {"device_id": a.device_id, "label": _label(devices[a.device_id]), "ip": devices[a.device_id].last_ip,
                 "assigned_by": a.assigned_by, "assigned_at": a.assigned_at, "notes": a.notes}
                for a in assignments.values() if a.floor_id == f.id and a.device_id in devices
            ]
            est = [
                {"device_id": cid, "label": _label(clients[cid]), "ip": clients[cid].last_ip,
                 "via_ap": _label(devices[e["ap_device_id"]]) if e["ap_device_id"] in devices else None,
                 "observed_at": e["observed_at"]}
                for cid, e in estimates.items() if e["floor_id"] == f.id and cid in clients
            ]
            floors.append({"id": f.id, "level": f.level, "name": f.name, "notes": f.notes,
                           "infrastructure": sorted(infra, key=lambda x: x["label"]),
                           "estimated_clients": sorted(est, key=lambda x: x["label"])})
        out.append({"id": b.id, "name": b.name, "notes": b.notes, "floors": floors})
    scanners = scanner_ips(db)
    assignable = [d for d in db.scalars(select(Device).order_by(Device.display_name, Device.last_ip)) if placement_refusal(d, scanners) is None]
    return {
        "buildings": out,
        "assignable_devices": [{"id": d.id, "label": _label(d), "ip": d.last_ip, "assigned": d.id in assignments} for d in assignable],
        "estimate_note": ESTIMATE_NOTE,
    }


@router.post("/buildings", status_code=201)
def create_building(body: BuildingCreate, db: Session = Depends(get_db)):
    name = clean_text(body.name, 120)
    if db.scalar(select(Building).where(Building.name == name)):
        raise ApiError(409, "exists", "A building with this name already exists.")
    b = Building(name=name, notes=clean_text(body.notes, 1000))
    db.add(b)
    db.flush()
    for i in range(body.floors):
        level = body.lowest_level + i
        db.add(Floor(building_id=b.id, level=level, name="Ground floor" if level == 0 else f"Floor {level}" if level > 0 else f"Basement {-level}"))
    audit.record(db, audit.actor_name(body.operator_label), "site.building_create", "success", name, {"building_id": b.id, "floors": body.floors})
    db.commit()
    return {"id": b.id}


@router.post("/buildings/{building_id}/delete")
def delete_building(building_id: int, body: OperatorBody, db: Session = Depends(get_db)):
    b = db.get(Building, building_id)
    if b is None:
        raise ApiError(404, "not_found", "Building not found.")
    db.delete(b)  # floors and their location assignments cascade
    audit.record(db, audit.actor_name(body.operator_label), "site.building_delete", "success", b.name, {"building_id": building_id})
    db.commit()
    return {"deleted": building_id}


@router.post("/floors/{floor_id}")
def update_floor(floor_id: int, body: FloorUpdate, db: Session = Depends(get_db)):
    f = db.get(Floor, floor_id)
    if f is None:
        raise ApiError(404, "not_found", "Floor not found.")
    f.name, f.notes = clean_text(body.name, 120), clean_text(body.notes, 1000)
    audit.record(db, audit.actor_name(body.operator_label), "site.floor_update", "success", f.name, {"floor_id": floor_id})
    db.commit()
    return {"id": f.id}


@router.post("/assign")
def assign(body: AssignBody, db: Session = Depends(get_db)):
    d = db.get(Device, body.device_id)
    f = db.get(Floor, body.floor_id)
    if d is None or f is None:
        raise ApiError(404, "not_found", "Device or floor not found.")
    refusal = placement_refusal(d, scanner_ips(db))
    if refusal:
        raise ApiError(400, "not_placeable", refusal)
    if body.room is not None:
        if body.x is None or body.z is None:
            raise ApiError(400, "position_required", "A room position needs both x and z.")
        layout, _ = effective_layout(f.building)
        problem = position_problem(layout, f.level, body.room, body.x, body.z)
        if problem:
            raise ApiError(400, "bad_position", problem)
    actor = audit.actor_name(body.operator_label)
    a = db.scalar(select(LocationAssignment).where(LocationAssignment.device_id == d.id))
    if a is None:
        a = LocationAssignment(device_id=d.id, floor_id=f.id, assigned_by=actor, assigned_at=utcnow())
        db.add(a)
    else:
        a.floor_id, a.assigned_by, a.assigned_at = f.id, actor, utcnow()
    a.room = body.room
    a.x, a.z = (round(body.x, 2), round(body.z, 2)) if body.room is not None else (None, None)
    a.tentative = body.tentative if body.room is not None else False
    if body.notes is not None:
        a.notes = clean_text(body.notes, 500)
    audit.record(db, actor, "site.assign", "success", _label(d),
                 {"device_id": d.id, "floor_id": f.id, "room": body.room, "tentative": a.tentative})
    db.commit()
    return {"device_id": d.id, "floor_id": f.id, "room": a.room, "x": a.x, "z": a.z, "tentative": a.tentative}


@router.post("/unassign")
def unassign(body: UnassignBody, db: Session = Depends(get_db)):
    a = db.scalar(select(LocationAssignment).where(LocationAssignment.device_id == body.device_id))
    if a is None:
        raise ApiError(404, "not_found", "This device has no documented floor.")
    db.delete(a)
    audit.record(db, audit.actor_name(body.operator_label), "site.unassign", "success", None, {"device_id": body.device_id})
    db.commit()
    return {"device_id": body.device_id}


# ------------------------------------------------------------------ 3D map: scene and layout


def _building(db: Session, building_id: int) -> Building:
    b = db.get(Building, building_id)
    if b is None:
        raise ApiError(404, "not_found", "Building not found.")
    return b


@router.get("/buildings/{building_id}/scene")
def scene(building_id: int, db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep)) -> dict:
    return build_scene(db, settings, _building(db, building_id), client_estimates(db, settings))


@router.get("/buildings/{building_id}/layout")
def get_layout(building_id: int, db: Session = Depends(get_db)) -> dict:
    layout, is_default = effective_layout(_building(db, building_id))
    return {"layout": layout, "is_default": is_default}


def _apply_layout(db: Session, b: Building, raw: dict, force: bool, actor: str, action: str) -> dict:
    floors = {f.level: f for f in b.floors}
    try:
        clean = validate_layout(map_floors(raw, list(floors)), list(floors))
    except LayoutError as e:
        audit.record(db, actor, action, "denied", b.name, {"building_id": b.id, "problems": e.problems[:20]})
        db.commit()
        raise ApiError(400, "invalid_layout", "The layout was not saved: " + " | ".join(e.problems[:12])) from None

    # Devices placed in rooms that would no longer exist (or no longer contain them).
    level_of = {f.id: f.level for f in floors.values()}
    affected = [
        a for a in db.scalars(select(LocationAssignment).where(LocationAssignment.floor_id.in_(level_of or {-1})))
        if a.room and position_problem(clean, level_of[a.floor_id], a.room, a.x or 0, a.z or 0)
    ]
    if affected and not force:
        names = ", ".join(_label(db.get(Device, a.device_id)) for a in affected[:10])
        raise ApiError(409, "placements_affected",
                       f"{len(affected)} placed device(s) would lose their room position: {names}. Apply anyway to move them to 'on a floor, no position'.")
    for a in affected:
        a.room, a.x, a.z, a.tentative = None, None, None, False

    # Optional placements by IP (from a layout.json exported by the standalone dollhouse).
    imported = skipped = 0
    scanners = scanner_ips(db)
    for ip, p in (raw.get("placements") or {}).items():
        d = db.scalar(select(Device).where(Device.last_ip == str(ip)))
        room = next((r for r in clean["rooms"] if isinstance(p, dict) and r["id"] == p.get("room")), None)
        if d is None or room is None or placement_refusal(d, scanners) or position_problem(clean, room["floor"], room["id"], p.get("x", -1), p.get("z", -1)):
            skipped += 1
            continue
        a = db.scalar(select(LocationAssignment).where(LocationAssignment.device_id == d.id)) or LocationAssignment(device_id=d.id, assigned_by=actor)
        a.floor_id, a.room, a.x, a.z = floors[room["floor"]].id, room["id"], p["x"], p["z"]
        a.tentative, a.assigned_by, a.assigned_at = bool(p.get("tentative")), actor, utcnow()
        db.add(a)
        imported += 1

    b.layout = clean
    audit.record(db, actor, action, "success", b.name,
                 {"building_id": b.id, "rooms": len(clean["rooms"]), "unplaced": len(affected), "placements_imported": imported})
    db.commit()
    return {"saved": True, "rooms": len(clean["rooms"]), "unplaced": len(affected), "placements_imported": imported, "placements_skipped": skipped}


@router.post("/buildings/{building_id}/layout")
def save_layout(building_id: int, body: LayoutBody, db: Session = Depends(get_db)) -> dict:
    if len(json.dumps(body.layout)) > 512 * 1024:
        raise ApiError(413, "too_large", "The layout is larger than 512 KB.")
    return _apply_layout(db, _building(db, building_id), body.layout, body.force, audit.actor_name(body.operator_label), "site.layout_save")


@router.post("/buildings/{building_id}/layout/template")
def apply_template(building_id: int, body: TemplateBody, db: Session = Depends(get_db)) -> dict:
    b = _building(db, building_id)
    if body.template == "home":
        if len(b.floors) < 2:
            raise ApiError(400, "too_few_floors", "The home template needs a building with at least 2 floors.")
        layout = home_template()
    elif body.template == "apartment":
        layout = apartment_template([f.level for f in b.floors])
    else:
        layout = open_plan([f.level for f in b.floors], {f.level: f.name for f in b.floors})
    return _apply_layout(db, b, layout, body.force, audit.actor_name(body.operator_label), f"site.layout_template_{body.template}")


def device_location(db: Session, settings: Settings, device_id: int) -> dict | None:
    """Location shown on a device page: documented, or estimated via the controller."""
    a = db.scalar(select(LocationAssignment).where(LocationAssignment.device_id == device_id))
    if a is not None:
        f = db.get(Floor, a.floor_id)
        return {"kind": "documented", "floor_id": f.id, "floor": f.name, "building": f.building.name, "note": "Documented by an administrator."}
    est = client_estimates(db, settings).get(device_id)
    if est is not None:
        f = db.get(Floor, est["floor_id"])
        ap = db.get(Device, est["ap_device_id"])
        return {"kind": "estimated", "floor_id": f.id, "floor": f.name, "building": f.building.name,
                "via_ap": _label(ap) if ap else None, "observed_at": est["observed_at"], "note": ESTIMATE_NOTE}
    return None
