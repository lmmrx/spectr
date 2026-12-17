from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from pydantic import Field

from spectr import audit
from spectr.config import Settings
from spectr.db.base import utcnow
from spectr.db.models import ACTIVE_SCAN_STATUSES, Device, RelationshipType, ScanJob, ScopeStatus, Subnet, TopologyEdge
from spectr.discovery.sanitize import clean_text
from spectr.inventory.service import identity_note
from spectr.topology.service import TopologyError, add_evidence, assess_edge, build_graph

from .deps import get_db, get_settings_dep
from .schemas import ScanJobOut, Strict
from .security import ApiError, require_session

router = APIRouter(prefix="/api", dependencies=[Depends(require_session)], tags=["topology"])

GRAPH_NOTICE = (
    "Connections are drawn only when evidence supports them (for example LLDP/CDP neighbour data "
    "or a controller's client table). Devices on the same subnet are not assumed to be connected. "
    "No evidence sources are configured yet, so most devices will appear without connections."
)


def _edge_dict(edge: TopologyEdge, a) -> dict:
    return {
        "id": edge.id,
        "source": edge.source_device_id,
        "target": edge.target_device_id,
        "relationship_type": edge.relationship_type,
        "verification_state": a.verification_state,
        "confidence": a.confidence,
        "evidence_source": a.evidence_source,
        "observed_at": a.observed_at,
        "explanation": a.explanation,
        "supporting_evidence": a.supporting,
        "contradicting_evidence": a.contradicting,
        "first_observed": edge.first_observed,
        "is_demo": edge.is_demo,
    }


def _node_dict(d: Device) -> dict:
    return {
        "id": d.id,
        "label": d.display_name or d.hostname or d.last_ip or f"device {d.id}",
        "ip": d.last_ip,
        "mac": d.mac,
        "hostname": d.hostname,
        "vendor": d.vendor,
        "device_class": d.device_class,
        "class_confidence": d.class_confidence,
        "identity_basis": d.identity_basis,
        "identity_note": identity_note(d),
        "last_seen": d.last_seen,
        "is_demo": d.is_demo,
    }


@router.get("/topology")
def topology(db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep)) -> dict:
    g = build_graph(db, timedelta(hours=settings.topology_stale_after_hours))
    return {
        "nodes": [_node_dict(d) for d in g.nodes],
        "edges": [_edge_dict(e, a) for e, a in g.edges],
        "hidden_edges_without_evidence": g.hidden_edges_without_evidence,
        "stale_after_hours": settings.topology_stale_after_hours,
        "notice": GRAPH_NOTICE,
    }


@router.get("/topology/edges/{edge_id}")
def edge_detail(edge_id: int, db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep)) -> dict:
    edge = db.get(TopologyEdge, edge_id)
    if edge is None:
        raise ApiError(404, "not_found", "Edge not found.")
    a = assess_edge(edge, utcnow(), timedelta(hours=settings.topology_stale_after_hours))
    if a is None:
        raise ApiError(404, "no_evidence", "This edge has no evidence and is not shown.")
    out = _edge_dict(edge, a)
    out["evidence"] = [
        {
            "id": ev.id,
            "evidence_source": ev.evidence_source,
            "observed_at": ev.observed_at,
            "supports": ev.supports,
            "scan_job_id": ev.scan_job_id,
            "details": ev.details,
        }
        for ev in sorted(edge.evidence, key=lambda e: e.observed_at, reverse=True)
    ]
    out["source_device"] = _node_dict(db.get(Device, edge.source_device_id))
    out["target_device"] = _node_dict(db.get(Device, edge.target_device_id))
    return out


class ManualEvidenceRequest(Strict):
    source_device_id: int
    target_device_id: int
    relationship_type: RelationshipType
    supports: bool = True
    note: str = Field(min_length=3, max_length=500)
    operator_label: str | None = Field(default=None, max_length=80)


@router.post("/topology/evidence", status_code=201)
def add_manual_evidence(body: ManualEvidenceRequest, db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep)):
    """Operator-documented evidence (e.g. from a cabling sheet). Always source 'manual', so never 'verified'."""
    actor = audit.actor_name(body.operator_label)
    try:
        edge = add_evidence(
            db, body.source_device_id, body.target_device_id, body.relationship_type, "manual", utcnow(),
            details={"note": clean_text(body.note, 500), "recorded_by": actor}, supports=body.supports,
        )
    except TopologyError as e:
        db.rollback()
        raise ApiError(404 if e.code == "unknown_device" else 400, e.code, e.message) from None
    audit.record(
        db, actor, "topology.evidence_add", "success", None,
        {"edge_id": edge.id, "supports": body.supports, "relationship_type": str(body.relationship_type)},
    )
    db.commit()
    return edge_detail(edge.id, db, settings)


@router.get("/overview")
def overview(db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep)) -> dict:
    by_basis = dict(db.execute(select(Device.identity_basis, func.count()).group_by(Device.identity_basis)).all())
    by_class = dict(db.execute(select(Device.device_class, func.count()).group_by(Device.device_class)).all())
    last = db.scalar(select(ScanJob).order_by(ScanJob.id.desc()).limit(1))
    active = db.scalar(select(ScanJob).where(ScanJob.status.in_(ACTIVE_SCAN_STATUSES)).limit(1))
    g = build_graph(db, timedelta(hours=settings.topology_stale_after_hours))
    edge_states: dict[str, int] = {}
    for _, a in g.edges:
        edge_states[a.verification_state] = edge_states.get(a.verification_state, 0) + 1
    return {
        "devices_total": sum(by_basis.values()),
        "devices_by_identity": by_basis,
        "devices_by_class": by_class,
        "approved_scopes": db.scalar(select(func.count(Subnet.id)).where(Subnet.scope_status == ScopeStatus.APPROVED)),
        "scans_total": db.scalar(select(func.count(ScanJob.id))),
        "last_scan": ScanJobOut.model_validate(last).model_dump() if last else None,
        "active_scan": ScanJobOut.model_validate(active).model_dump() if active else None,
        "edges_by_state": edge_states,
    }
