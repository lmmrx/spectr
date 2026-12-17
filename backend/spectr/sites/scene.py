"""Builds the 3D-map scene for one building from live SPECTR data.

Every device appears exactly once: pinned in a room, or in one tray.
  placed / tentative : fixed device with a room position, set by an operator
  floor_only         : fixed device documented on a floor, without a position
  unplaced           : fixed device with no location yet
  roaming            : randomized (private) MAC; never pinned, may show a controller floor estimate
  unidentified       : type unknown; never pinned
"""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from spectr.config import Settings
from spectr.db.base import utcnow
from spectr.db.models import Building, Device, LocationAssignment, ScanJob, TopologyEdge
from spectr.inventory.classify import DEVICE_TYPES
from spectr.topology.service import assess_edge

from .layout import EDGE_MARGIN, in_opening, inside, open_plan, scene_geometry

FAMILY = {
    "router": "network", "access_point": "network", "switch": "network", "network_equipment": "network",
    "computer": "computer", "nas": "computer", "phone": "personal", "client_device": "personal",
    "tv_media": "media", "game_console": "media", "iot": "media", "camera": "media", "printer": "media",
    "unknown": "unknown",
}


def scanner_ips(db: Session) -> set[str]:
    return {ip for (ip,) in db.execute(select(ScanJob.local_address).where(ScanJob.local_address.is_not(None)).distinct())}


def category(d: Device, scanners: set[str]) -> str:
    if d.mac_randomized:
        return "roaming"
    if d.device_class == "unknown" and not (d.identity_basis == "ip_only" and d.last_ip in scanners):
        return "unidentified"
    return "fixed"


def placement_refusal(d: Device, scanners: set[str]) -> str | None:
    cat = category(d, scanners)
    if cat == "roaming":
        return "Roaming devices (private, changing MAC addresses) are never pinned to a room."
    if cat == "unidentified":
        return "Unidentified devices are never pinned. Set the device's type first if you know what it is."
    return None


def effective_layout(b: Building) -> tuple[dict, bool]:
    """The building's saved layout, or a generated open-plan default."""
    if b.layout:
        return b.layout, False
    return open_plan([f.level for f in b.floors], {f.level: f.name for f in b.floors}), True


def position_problem(layout: dict, level: int, room_id: str, x: float, z: float) -> str | None:
    room = next((r for r in layout["rooms"] if r["id"] == room_id), None)
    if room is None or room["floor"] != level:
        return f"Room {room_id!r} is not on that floor of this building's layout."
    if not inside(room, x, z, EDGE_MARGIN):
        return f"Position ({x}, {z}) is outside {room['name']} (keep {EDGE_MARGIN} m from its walls)."
    if in_opening(room, x, z):
        return f"Position ({x}, {z}) is over the stairwell in {room['name']}."
    return None


def build_scene(db: Session, settings: Settings, b: Building, estimates: dict[int, dict]) -> dict:
    layout, is_default = effective_layout(b)
    floors = sorted(b.floors, key=lambda f: f.level)
    level_of = {f.id: f.level for f in floors}
    name_of = {f.level: f.name for f in floors}
    scanners = scanner_ips(db)
    assignments = {a.device_id: a for a in db.scalars(select(LocationAssignment).where(LocationAssignment.floor_id.in_(level_of or {-1})))}
    other_buildings = {a.device_id for a in db.scalars(select(LocationAssignment).where(LocationAssignment.floor_id.not_in(level_of or {-1})))}

    devices = []
    for d in db.scalars(select(Device).order_by(Device.id)):
        cat = category(d, scanners)
        is_scanner = d.identity_basis == "ip_only" and d.last_ip in scanners
        dtype = "computer" if is_scanner and d.device_class == "unknown" else d.device_class
        a = assignments.get(d.id)
        status, room, x, z, level = {"roaming": "roaming", "unidentified": "unidentified"}.get(cat, "unplaced"), None, None, None, None
        if cat == "fixed" and a is not None:
            level = level_of[a.floor_id]
            if a.room and a.x is not None and a.z is not None and position_problem(layout, level, a.room, a.x, a.z) is None:
                status, room, x, z = ("tentative" if a.tentative else "placed"), a.room, a.x, a.z
            else:
                status = "floor_only"
        elif cat == "fixed" and d.id in other_buildings:
            status = "elsewhere"
        est = estimates.get(d.id)
        devices.append({
            "id": d.id, "ip": d.last_ip, "name": d.display_name or d.hostname or ("This computer (ran the scans)" if is_scanner else DEVICE_TYPES.get(dtype, dtype)),
            "mac": d.mac, "mac_randomized": d.mac_randomized, "vendor": d.vendor, "hostname": d.hostname,
            "type": dtype, "type_label": DEVICE_TYPES.get(dtype, dtype), "type_confidence": 0.9 if is_scanner and d.device_class == "unknown" else d.class_confidence,
            "type_source": d.class_source, "family": FAMILY.get(dtype, "unknown"), "category": cat, "status": status,
            "floor": level, "floor_name": name_of.get(level) if level is not None else None, "room": room, "x": x, "z": z,
            "is_this_computer": is_scanner, "last_seen": d.last_seen,
            "estimate": None if est is None or est["floor_id"] not in level_of else {
                "floor": level_of[est["floor_id"]], "floor_name": name_of[level_of[est["floor_id"]]], "observed_at": est["observed_at"]},
        })

    placed = {d["id"] for d in devices if d["status"] in ("placed", "tentative")}
    stale = timedelta(hours=settings.topology_stale_after_hours)
    links = []
    for e in db.scalars(select(TopologyEdge)):
        if e.source_device_id in placed and e.target_device_id in placed:
            a = assess_edge(e, utcnow(), stale)
            if a is not None:
                links.append({"id": e.id, "source": e.source_device_id, "target": e.target_device_id,
                              "relationship_type": e.relationship_type, "verification_state": a.verification_state,
                              "confidence": a.confidence, "evidence_source": a.evidence_source, "observed_at": a.observed_at})

    trays = {k: [d["id"] for d in devices if d["status"] == k] for k in ("unplaced", "floor_only", "roaming", "unidentified", "elsewhere")}
    last_scan = db.scalar(select(ScanJob.finished_at).where(ScanJob.finished_at.is_not(None)).order_by(ScanJob.finished_at.desc()).limit(1))
    return {
        "building": {"id": b.id, "name": b.name},
        "floors": [{"id": f.id, "level": f.level, "name": f.name} for f in floors],
        "layout": scene_geometry(layout),
        "layout_is_default": is_default,
        "devices": devices,
        "trays": trays,
        "links": links,
        "meta": {
            "last_scan": last_scan,
            "schematic_note": "Schematic, not to scale. Room geometry was not measured.",
            "assumed_note": "Dashed outlines mark assumed rooms (not surveyed).",
            "readings_note": "No Wi-Fi survey readings are recorded, so the mascot's walk is a tour, not a survey replay.",
            "links_note": "Only evidence-backed links between placed devices are drawn. Same-subnet devices are not assumed connected.",
        },
    }
