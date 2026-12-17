"""Schematic building layouts for the 3D map: templates, validation and geometry.

A layout is plain JSON (metres, schematic): ``house``, ``rooms``, ``doors``,
``furniture`` and the mascot's ``walk``. ``floor`` values are the building's
floor *levels*. Every problem is reported; a layout with problems is rejected.
"""

from __future__ import annotations

import json
from pathlib import Path

EPS = 1e-6
EDGE_MARGIN = 0.15
MAX_ROOMS = 400  # a 5-floor hotel with ~37 spaces per floor needs ~190
MAX_FURNITURE = 1200
MAX_WALK = 400
DEFAULT_HOUSE = {"width": 12, "depth": 9, "wall_height": 1.0, "wall_thickness": 0.12, "storey_height": 2.7}
TEMPLATES_DIR = Path(__file__).parent / "templates"
FURNITURE_TYPES = {
    "sofa", "armchair", "bed", "coffee_table", "table", "desk", "chair", "tv_stand", "counter", "fridge", "washer",
    "bookshelf", "wardrobe", "shelf", "nightstand", "plant", "sink", "toilet", "bathtub", "rug", "railing", "stairs",
}


class LayoutError(ValueError):
    def __init__(self, problems: list[str]):
        super().__init__("; ".join(problems))
        self.problems = problems


# ------------------------------------------------------------------ geometry helpers


def inside(room: dict, x: float, z: float, margin: float = 0.0) -> bool:
    return (room["x"] + margin - EPS <= x <= room["x"] + room["w"] - margin + EPS
            and room["z"] + margin - EPS <= z <= room["z"] + room["d"] - margin + EPS)


def in_opening(room: dict, x: float, z: float) -> bool:
    o = room.get("opening")
    return bool(o) and o["x"] < x < o["x"] + o["w"] and o["z"] < z < o["z"] + o["d"]


def footprint(f: dict) -> tuple[float, float, float, float]:
    w, d = (f["d"], f["w"]) if abs(f.get("rot", 0)) % 180 == 90 else (f["w"], f["d"])
    return f["x"] - w / 2, f["x"] + w / 2, f["z"] - d / 2, f["z"] + d / 2


def wall_segments(layout: dict) -> list[dict]:
    """Unique wall segments per floor (shared walls merged), with door gaps cut out."""
    out = []
    for level in sorted({r["floor"] for r in layout["rooms"]}):
        lines: dict[tuple[str, float], list[list[float]]] = {}
        for r in (r for r in layout["rooms"] if r["floor"] == level):
            x0, x1, z0, z1 = r["x"], r["x"] + r["w"], r["z"], r["z"] + r["d"]
            for key, span in ((("z", z0), [x0, x1]), (("z", z1), [x0, x1]), (("x", x0), [z0, z1]), (("x", x1), [z0, z1])):
                lines.setdefault((key[0], round(key[1], 3)), []).append(span)
        for (axis, at), intervals in lines.items():
            intervals.sort()
            merged: list[list[float]] = []
            for a, b in intervals:
                if merged and a <= merged[-1][1] + EPS:
                    merged[-1][1] = max(merged[-1][1], b)
                else:
                    merged.append([a, b])
            cuts = []
            for dr in (d for d in layout["doors"] if d["floor"] == level):
                if axis == "x" and abs(dr["x"] - at) < 0.01:
                    cuts.append((dr["z"] - dr["width"] / 2, dr["z"] + dr["width"] / 2))
                elif axis == "z" and abs(dr["z"] - at) < 0.01:
                    cuts.append((dr["x"] - dr["width"] / 2, dr["x"] + dr["width"] / 2))
            for a, b in merged:
                pieces = [(a, b)]
                for c0, c1 in cuts:
                    nxt = []
                    for p0, p1 in pieces:
                        if c1 <= p0 or c0 >= p1:
                            nxt.append((p0, p1))
                            continue
                        if c0 > p0:
                            nxt.append((p0, c0))
                        if c1 < p1:
                            nxt.append((c1, p1))
                    pieces = nxt
                out.extend({"floor": level, "axis": axis, "at": at, "from": round(p0, 3), "to": round(p1, 3)}
                           for p0, p1 in pieces if p1 - p0 > 0.05)
    return out


def floor_rects(room: dict) -> list[dict]:
    """Floor plate rectangles for a room, leaving out a stairwell opening if any."""
    x0, z0, w, d = room["x"], room["z"], room["w"], room["d"]
    o = room.get("opening")
    if not o:
        return [{"x": x0, "z": z0, "w": w, "d": d}]
    rects = [
        {"x": x0, "z": z0, "w": w, "d": o["z"] - z0},
        {"x": x0, "z": o["z"] + o["d"], "w": w, "d": z0 + d - (o["z"] + o["d"])},
        {"x": x0, "z": o["z"], "w": o["x"] - x0, "d": o["d"]},
        {"x": o["x"] + o["w"], "z": o["z"], "w": x0 + w - (o["x"] + o["w"]), "d": o["d"]},
    ]
    return [{k: round(v, 3) for k, v in r.items()} for r in rects if r["w"] > 0.01 and r["d"] > 0.01]


# ------------------------------------------------------------------ templates


def open_plan(levels: list[int], names: dict[int, str]) -> dict:
    """One open-plan room per floor, with stairs; works for any number of floors."""
    levels = sorted(levels)
    stairs_rect = {"x": 0.4, "z": 5.0, "w": 1.0, "d": 3.0}
    rooms, furniture, walk = [], [], []
    for i, lv in enumerate(levels):
        room = {"id": f"floor{lv}", "floor": lv, "name": f"{names.get(lv, f'Floor {lv}')} (open plan)",
                "x": 0, "z": 0, "w": 12, "d": 9, "material": "wood", "assumed": True}
        if i > 0:
            room["opening"] = {**stairs_rect, "note": "stairwell"}
        rooms.append(room)
        if i < len(levels) - 1:
            furniture.append({"room": room["id"], "type": "stairs", "x": 0.9, "z": 6.5, "w": 1.0, "d": 3.0, "h": 1.35})
        walk.append({"floor": lv, "x": 6.0, "z": 4.5, "stop": room["id"], "dwell": 2.5})
    return {"house": dict(DEFAULT_HOUSE), "rooms": rooms, "doors": [], "furniture": furniture, "walk": walk}


def home_template() -> dict:
    t = json.loads((TEMPLATES_DIR / "home.json").read_text(encoding="utf-8"))
    return {k: t[k] for k in ("house", "floors", "rooms", "doors", "furniture", "walk")}


def apartment_template(levels: list[int]) -> dict:
    """The one-storey apartment repeated on every floor.

    With one floor, room ids are the template's own (bed1, living, ...). With more,
    ids get a level prefix (``L2_bed1``) and the storage room holds the stairs.
    """
    t = json.loads((TEMPLATES_DIR / "apartment.json").read_text(encoding="utf-8"))
    levels = sorted(levels)
    multi = len(levels) > 1
    st = t["stairs"]
    rooms, doors, furniture, walk = [], [], [], []
    for i, lv in enumerate(levels):
        rid = (lambda r, lv=lv: f"L{lv}_{r}") if multi else (lambda r: r)
        for r in t["rooms"]:
            room = {**r, "id": rid(r["id"]), "floor": lv, "assumed": True}
            if multi and r["id"] == st["room"]:
                room["name"] = f"{r['name']} & stairs"
                if i > 0:
                    room["opening"] = {k: st[k] for k in ("x", "z", "w", "d")}
            rooms.append(room)
        doors += [{**d, "floor": lv} for d in t["doors"]]
        furniture += [{**f, "room": rid(f["room"])} for f in t["furniture"]]
        if multi and i < len(levels) - 1:
            furniture.append({"room": rid(st["room"]), "type": "stairs", "x": st["x"] + st["w"] / 2, "z": st["z"] + st["d"] / 2,
                              "w": st["w"], "d": st["d"], "h": st["h"]})
        walk += [{**w, "floor": lv, **({"stop": rid(w["stop"])} if "stop" in w else {})} for w in t["walk"]]
    return {"house": dict(t["house"]), "rooms": rooms, "doors": doors, "furniture": furniture, "walk": walk}


def map_floors(layout: dict, levels: list[int]) -> dict:
    """Map a layout's floor numbers onto the building's levels, in order (lowest to lowest)."""
    used = sorted({r["floor"] for r in layout.get("rooms", []) if isinstance(r, dict) and isinstance(r.get("floor"), int)})
    if not used or set(used) <= set(levels):
        return layout
    if len(used) > len(levels):
        raise LayoutError([f"The layout has {len(used)} floors but the building has only {len(levels)}."])
    m = dict(zip(used, sorted(levels), strict=False))
    out = json.loads(json.dumps(layout))
    for key in ("rooms", "doors", "walk"):
        for item in out.get(key, []):
            if isinstance(item, dict) and item.get("floor") in m:
                item["floor"] = m[item["floor"]]
    out.pop("floors", None)
    return out


# ------------------------------------------------------------------ validation


def _num(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def validate(layout: dict, levels: list[int]) -> dict:
    """Return a clean layout or raise LayoutError listing every problem."""
    p: list[str] = []
    if not isinstance(layout, dict):
        raise LayoutError(["Layout must be a JSON object."])
    house = {**DEFAULT_HOUSE, **(layout.get("house") or {})}
    for k in DEFAULT_HOUSE:
        if not _num(house[k]) or house[k] <= 0 or house[k] > 200:
            p.append(f"house.{k} must be a positive number.")
    rooms_in = layout.get("rooms") or []
    if not isinstance(rooms_in, list) or not rooms_in:
        raise LayoutError(["The layout needs at least one room."])
    if len(rooms_in) > MAX_ROOMS:
        p.append(f"At most {MAX_ROOMS} rooms.")

    rooms: list[dict] = []
    ids: set[str] = set()
    for i, r in enumerate(rooms_in):
        if not isinstance(r, dict):
            p.append(f"Room {i} is not an object.")
            continue
        rid = str(r.get("id", ""))[:64]
        if not rid or not rid.replace("_", "").replace("-", "").isalnum():
            p.append(f"Room {i} needs an id made of letters, digits, - or _.")
        if rid in ids:
            p.append(f"Room id {rid!r} is used twice.")
        ids.add(rid)
        if r.get("floor") not in levels:
            p.append(f"Room {rid} is on floor {r.get('floor')!r}, which this building does not have (levels {levels}).")
        if not all(_num(r.get(k)) for k in ("x", "z", "w", "d")) or r.get("w", 0) <= 0 or r.get("d", 0) <= 0:
            p.append(f"Room {rid} needs numeric x, z and positive w, d.")
            continue
        clean = {"id": rid, "floor": r.get("floor"), "name": str(r.get("name") or rid)[:80], "x": r["x"], "z": r["z"],
                 "w": r["w"], "d": r["d"], "material": "tile" if r.get("material") == "tile" else "wood",
                 "assumed": r.get("assumed", True) is not False}
        o = r.get("opening")
        if o:
            if not (isinstance(o, dict) and all(_num(o.get(k)) for k in ("x", "z", "w", "d"))):
                p.append(f"Room {rid} has an invalid opening.")
            elif not (inside(clean, o["x"], o["z"]) and inside(clean, o["x"] + o["w"], o["z"] + o["d"])):
                p.append(f"The opening in room {rid} is not inside the room.")
            else:
                clean["opening"] = {k: o[k] for k in ("x", "z", "w", "d")}
        rooms.append(clean)

    for a_i, a in enumerate(rooms):
        for b in rooms[a_i + 1:]:
            if a["floor"] == b["floor"] and a["x"] < b["x"] + b["w"] - EPS and b["x"] < a["x"] + a["w"] - EPS \
                    and a["z"] < b["z"] + b["d"] - EPS and b["z"] < a["z"] + a["d"] - EPS:
                p.append(f"Rooms {a['id']} and {b['id']} overlap on floor {a['floor']}.")
    by_id = {r["id"]: r for r in rooms}

    doors = []
    for i, dr in enumerate(layout.get("doors") or []):
        if not (isinstance(dr, dict) and all(_num(dr.get(k)) for k in ("x", "z", "width")) and dr.get("floor") in levels):
            p.append(f"Door {i} needs floor, x, z and width.")
            continue
        on_wall = any(r["floor"] == dr["floor"] and (
            (abs(dr["x"] - r["x"]) < 0.01 or abs(dr["x"] - r["x"] - r["w"]) < 0.01) and r["z"] - EPS <= dr["z"] <= r["z"] + r["d"] + EPS
            or (abs(dr["z"] - r["z"]) < 0.01 or abs(dr["z"] - r["z"] - r["d"]) < 0.01) and r["x"] - EPS <= dr["x"] <= r["x"] + r["w"] + EPS
        ) for r in rooms)
        if not on_wall:
            p.append(f"Door {i} at ({dr['x']}, {dr['z']}) on floor {dr['floor']} is not on any wall.")
        doors.append({"floor": dr["floor"], "x": dr["x"], "z": dr["z"], "width": min(max(dr["width"], 0.5), 3.0)})

    furniture = []
    items = layout.get("furniture") or []
    if len(items) > MAX_FURNITURE:
        p.append(f"At most {MAX_FURNITURE} furniture items.")
    for i, f in enumerate(items[:MAX_FURNITURE]):
        if not (isinstance(f, dict) and all(_num(f.get(k)) for k in ("x", "z", "w", "d", "h"))):
            p.append(f"Furniture {i} needs numeric x, z, w, d and h.")
            continue
        r = by_id.get(f.get("room"))
        if r is None:
            p.append(f"Furniture {i} ({f.get('type')}) is in unknown room {f.get('room')!r}.")
            continue
        if not inside(r, f["x"], f["z"]):
            p.append(f"Furniture {i} ({f.get('type')}) at ({f['x']}, {f['z']}) is outside room {r['id']}.")
        ftype = f.get("type") if f.get("type") in FURNITURE_TYPES else "shelf"
        furniture.append({"room": r["id"], "type": ftype, "x": f["x"], "z": f["z"], "w": f["w"], "d": f["d"], "h": f["h"],
                          **({"rot": f["rot"]} if _num(f.get("rot")) else {})})

    walk = []
    steps = layout.get("walk") or []
    if len(steps) > MAX_WALK:
        p.append(f"At most {MAX_WALK} walk points.")
    for i, w in enumerate(steps[:MAX_WALK]):
        if not (isinstance(w, dict) and _num(w.get("x")) and _num(w.get("z")) and w.get("floor") in levels):
            p.append(f"Walk point {i} needs floor, x and z.")
            continue
        point = {"floor": w["floor"], "x": w["x"], "z": w["z"]}
        if "stop" in w:
            r = by_id.get(w["stop"])
            if r is None or r["floor"] != w["floor"] or not inside(r, w["x"], w["z"], EDGE_MARGIN):
                p.append(f"Walk stop {i} ({w['stop']}) is not inside that room.")
            point["stop"] = w["stop"]
            point["dwell"] = min(max(float(w.get("dwell", 2.5)), 0.5), 10)
        walk.append(point)

    clean = {"house": house, "rooms": rooms, "doors": doors, "furniture": furniture, "walk": walk}
    if not p:
        p.extend(walk_collisions(clean))
    if p:
        raise LayoutError(p)
    return clean


def walk_collisions(layout: dict) -> list[str]:
    """Walk segments must stay inside rooms, cross walls only at doors, avoid furniture and stairwells."""
    body = 0.15
    t = layout["house"]["wall_thickness"] / 2 + 0.04
    walls = wall_segments(layout)
    rooms = layout["rooms"]
    room_floor = {r["id"]: r["floor"] for r in rooms}
    problems: list[str] = []
    w = layout["walk"]
    for i in range(len(w)):
        a, b = w[i], w[(i + 1) % len(w)]
        if a["floor"] != b["floor"]:
            continue
        n = max(1, int(((b["x"] - a["x"]) ** 2 + (b["z"] - a["z"]) ** 2) ** 0.5 / 0.05))
        fl = [r for r in rooms if r["floor"] == a["floor"]]
        for k in range(n + 1):
            x = a["x"] + (b["x"] - a["x"]) * k / n
            z = a["z"] + (b["z"] - a["z"]) * k / n
            why = None
            if not any(inside(r, x, z) for r in fl):
                why = "leaves the building"
            elif any(in_opening(r, x, z) for r in fl):
                why = "crosses a stairwell opening"
            else:
                for s in (s for s in walls if s["floor"] == a["floor"]):
                    along, across = (x, z) if s["axis"] == "z" else (z, x)
                    if abs(across - s["at"]) < t and s["from"] - t < along < s["to"] + t:
                        why = "walks through a wall (no door there)"
                        break
                if why is None:
                    for f in layout["furniture"]:
                        if room_floor.get(f["room"]) != a["floor"] or f["type"] == "rug":
                            continue
                        x0, x1, z0, z1 = footprint(f)
                        if x0 - body < x < x1 + body and z0 - body < z < z1 + body:
                            why = f"walks into the {f['type']} in {f['room']}"
                            break
            if why:
                problems.append(f"Walk segment {i}→{(i + 1) % len(w)} on floor {a['floor']} {why} near ({x:.2f}, {z:.2f}).")
                break
    return problems


def scene_geometry(layout: dict) -> dict:
    """Layout plus derived geometry for drawing (rooms with floor rects, wall segments)."""
    return {**layout, "rooms": [{**r, "rects": floor_rects(r)} for r in layout["rooms"]], "walls": wall_segments(layout)}
