"""Evidence-based topology.

An edge is shown only if at least one evidence record supports it. SPECTR never
creates edges from shared subnets, nearby IPs, matching SSIDs or discovery alone;
there is deliberately no function here that does so.

Verification state is derived from the evidence every time it is read:

* ``contradicted`` - the most recent evidence contradicts the edge
* ``stale``        - the newest supporting evidence is older than the stale window
* ``verified``     - fresh evidence from a source that observes the link directly
                     (LLDP, CDP, a wireless controller's association table)
* ``unverified``   - fresh evidence from a weaker source (manual documentation, ...)

``inferred`` and ``unknown`` relationship types are never shown as verified.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from spectr.db.base import utcnow
from spectr.db.models import Device, EdgeEvidence, RelationshipType, TopologyEdge, VerificationState

# Sources that observe a relationship directly, and the relationship types each can verify.
DIRECT_SOURCES: dict[str, set[str]] = {
    "lldp": {RelationshipType.PHYSICAL_LINK},
    "cdp": {RelationshipType.PHYSICAL_LINK},
    "controller": {RelationshipType.WIRELESS_ASSOCIATION, RelationshipType.PHYSICAL_LINK},
}
WEAK_SOURCES = {"manual", "snmp_fdb", "arp_table"}
KNOWN_SOURCES = set(DIRECT_SOURCES) | WEAK_SOURCES

BASE_CONFIDENCE = {"lldp": 0.9, "cdp": 0.9, "controller": 0.85, "manual": 0.6, "snmp_fdb": 0.5, "arp_table": 0.3}
NEVER_VERIFIED = {RelationshipType.INFERRED, RelationshipType.UNKNOWN}


class TopologyError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class EdgeAssessment:
    verification_state: str
    confidence: float
    evidence_source: str
    observed_at: datetime
    explanation: str
    supporting: int
    contradicting: int


@dataclass
class Graph:
    nodes: list[Device] = field(default_factory=list)
    edges: list[tuple[TopologyEdge, EdgeAssessment]] = field(default_factory=list)
    hidden_edges_without_evidence: int = 0


def assess_edge(edge: TopologyEdge, now: datetime, stale_after: timedelta) -> EdgeAssessment | None:
    """Derive state from evidence. Returns None when there is no evidence at all."""
    evidence = sorted(edge.evidence, key=lambda e: e.observed_at)
    if not evidence:
        return None
    supporting = [e for e in evidence if e.supports]
    contradicting = [e for e in evidence if not e.supports]
    latest = evidence[-1]

    if not latest.supports:
        return EdgeAssessment(
            VerificationState.CONTRADICTED, 0.1, latest.evidence_source, latest.observed_at,
            f"Most recent evidence ({latest.evidence_source}, {latest.observed_at:%Y-%m-%d %H:%M} UTC) "
            "contradicts this relationship.",
            len(supporting), len(contradicting),
        )

    newest = supporting[-1]
    source = newest.evidence_source
    confidence = BASE_CONFIDENCE.get(source, 0.3)
    if contradicting:
        confidence *= 0.7  # older contradictions still lower confidence

    if now - newest.observed_at > stale_after:
        return EdgeAssessment(
            VerificationState.STALE, round(confidence * 0.5, 2), source, newest.observed_at,
            f"Last confirmed by {source} on {newest.observed_at:%Y-%m-%d %H:%M} UTC; "
            f"no evidence in the last {int(stale_after.total_seconds() // 3600)} hours.",
            len(supporting), len(contradicting),
        )

    rel = edge.relationship_type
    if rel not in NEVER_VERIFIED and rel in DIRECT_SOURCES.get(source, set()):
        state, why = VerificationState.VERIFIED, f"Directly observed by {source}."
    else:
        state = VerificationState.UNVERIFIED
        if rel in NEVER_VERIFIED:
            confidence = min(confidence, 0.4)
            why = f"Relationship type '{rel}' is never treated as verified."
        else:
            why = f"Source '{source}' does not observe this relationship directly."
    return EdgeAssessment(state, round(confidence, 2), source, newest.observed_at, why, len(supporting), len(contradicting))


def build_graph(session: Session, stale_after: timedelta, now: datetime | None = None) -> Graph:
    now = now or utcnow()
    graph = Graph(nodes=list(session.scalars(select(Device).order_by(Device.id))))
    edges = session.scalars(select(TopologyEdge).options(selectinload(TopologyEdge.evidence))).all()
    for edge in edges:
        a = assess_edge(edge, now, stale_after)
        if a is None:
            graph.hidden_edges_without_evidence += 1
            continue
        graph.edges.append((edge, a))
    return graph


def add_evidence(
    session: Session,
    source_device_id: int,
    target_device_id: int,
    relationship_type: str,
    evidence_source: str,
    observed_at: datetime,
    details: dict | None = None,
    supports: bool = True,
    scan_job_id: int | None = None,
) -> TopologyEdge:
    """The only way edges are created: together with the evidence that supports them."""
    if source_device_id == target_device_id:
        raise TopologyError("self_edge", "A device cannot be linked to itself.")
    try:
        rel = RelationshipType(relationship_type)
    except ValueError:
        raise TopologyError("bad_relationship", "Unknown relationship type.") from None
    if evidence_source not in KNOWN_SOURCES:
        raise TopologyError("bad_source", "Unknown evidence source.")
    for dev_id in (source_device_id, target_device_id):
        if session.get(Device, dev_id) is None:
            raise TopologyError("unknown_device", f"Device {dev_id} does not exist.")

    edge = session.scalar(
        select(TopologyEdge).where(
            TopologyEdge.source_device_id == source_device_id,
            TopologyEdge.target_device_id == target_device_id,
            TopologyEdge.relationship_type == rel,
        )
    )
    if edge is None:
        if not supports:
            raise TopologyError("no_edge", "Cannot record contradicting evidence for an edge that does not exist.")
        edge = TopologyEdge(
            source_device_id=source_device_id, target_device_id=target_device_id, relationship_type=rel,
            first_observed=observed_at, last_observed=observed_at,
        )
        session.add(edge)
        session.flush()
    edge.last_observed = max(edge.last_observed, observed_at)
    session.add(
        EdgeEvidence(
            edge_id=edge.id, evidence_source=evidence_source, observed_at=observed_at,
            supports=supports, details=details or {}, scan_job_id=scan_job_id,
        )
    )
    session.flush()
    session.refresh(edge)
    # Cache the derived state on the row for queries; reads always recompute.
    a = assess_edge(edge, utcnow(), timedelta(days=36500))
    if a:
        edge.verification_state, edge.confidence = a.verification_state, a.confidence
    return edge
