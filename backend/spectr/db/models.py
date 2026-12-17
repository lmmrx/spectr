"""Database models.

The full schema for all phases is defined here so the first migration is
stable. Tables used only by later phases are marked in their docstrings.
Credentials are never stored in this database.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .base import Base, UTCDateTime, utcnow


class ScopeStatus(StrEnum):
    APPROVED = "approved"
    REVOKED = "revoked"


class ScanStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"
    FAILED = "failed"
    INTERRUPTED = "interrupted"


ACTIVE_SCAN_STATUSES = (ScanStatus.QUEUED, ScanStatus.RUNNING)


class ScanType(StrEnum):
    HOST_DISCOVERY = "host_discovery"
    SERVICE_LIGHT = "service_light"


class IdentityBasis(StrEnum):
    MAC = "mac"
    IP_HOSTNAME = "ip_hostname"
    IP_ONLY = "ip_only"


class RelationshipType(StrEnum):
    PHYSICAL_LINK = "physical_link"
    WIRELESS_ASSOCIATION = "wireless_association"
    LOGICAL = "logical"
    INFERRED = "inferred"
    UNKNOWN = "unknown"


class VerificationState(StrEnum):
    VERIFIED = "verified"
    UNVERIFIED = "unverified"
    STALE = "stale"
    CONTRADICTED = "contradicted"


# --------------------------------------------------------------------------- sites


class Building(Base):
    """Phase 5 UI. Manually documented building."""

    __tablename__ = "buildings"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    notes: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    # Schematic 3D layout (rooms, doors, furniture, tour). None = generated open-plan default.
    layout: Mapped[dict | None] = mapped_column(JSON)

    floors: Mapped[list[Floor]] = relationship(back_populates="building", cascade="all, delete-orphan")


class Floor(Base):
    __tablename__ = "floors"
    __table_args__ = (UniqueConstraint("building_id", "level", name="uq_floors_building_level"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    building_id: Mapped[int] = mapped_column(ForeignKey("buildings.id", ondelete="CASCADE"))
    level: Mapped[int] = mapped_column(Integer)
    name: Mapped[str] = mapped_column(String(120))
    notes: Mapped[str | None] = mapped_column(Text)

    building: Mapped[Building] = relationship(back_populates="floors")


# --------------------------------------------------------------------------- scope


class Subnet(Base):
    """A network range. Only rows with scope_status=approved may be scanned."""

    __tablename__ = "subnets"
    id: Mapped[int] = mapped_column(primary_key=True)
    cidr: Mapped[str] = mapped_column(String(43), unique=True)
    label: Mapped[str] = mapped_column(String(120))
    scope_status: Mapped[str] = mapped_column(String(16), default=ScopeStatus.APPROVED)
    approved_by: Mapped[str] = mapped_column(String(200))
    approved_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    revoked_by: Mapped[str | None] = mapped_column(String(200))
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    notes: Mapped[str | None] = mapped_column(Text)


# --------------------------------------------------------------------------- scans


class ScanJob(Base):
    __tablename__ = "scan_jobs"
    id: Mapped[int] = mapped_column(primary_key=True)
    target_cidr: Mapped[str] = mapped_column(String(43))
    scope_id: Mapped[int | None] = mapped_column(ForeignKey("subnets.id", ondelete="SET NULL"))
    scan_type: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16), default=ScanStatus.QUEUED, index=True)
    results_complete: Mapped[bool] = mapped_column(Boolean, default=False)
    initiated_by: Mapped[str] = mapped_column(String(200))
    interface_name: Mapped[str | None] = mapped_column(String(200))
    local_address: Mapped[str | None] = mapped_column(String(45))
    address_count: Mapped[int] = mapped_column(Integer)
    nmap_args: Mapped[list] = mapped_column(JSON, default=list)
    nmap_version: Mapped[str | None] = mapped_column(String(64))
    requested_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    hosts_seen: Mapped[int] = mapped_column(Integer, default=0)
    message: Mapped[str | None] = mapped_column(String(500))


# --------------------------------------------------------------------------- inventory


class Device(Base):
    __tablename__ = "devices"
    id: Mapped[int] = mapped_column(primary_key=True)
    identity_key: Mapped[str] = mapped_column(String(400), unique=True)
    identity_basis: Mapped[str] = mapped_column(String(16))
    display_name: Mapped[str | None] = mapped_column(String(200))
    mac: Mapped[str | None] = mapped_column(String(17), index=True)
    mac_randomized: Mapped[bool] = mapped_column(Boolean, default=False)
    hostname: Mapped[str | None] = mapped_column(String(253))
    vendor: Mapped[str | None] = mapped_column(String(128))
    device_class: Mapped[str] = mapped_column(String(32), default="unknown")
    class_confidence: Mapped[float] = mapped_column(Float, default=0.0)
    class_reason: Mapped[str | None] = mapped_column(String(300))
    class_source: Mapped[str] = mapped_column(String(16), default="auto", server_default="auto")  # auto | manual
    seen_as_gateway_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_ip: Mapped[str | None] = mapped_column(String(45), index=True)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False)
    notes: Mapped[str | None] = mapped_column(Text)

    __table_args__ = (
        CheckConstraint("class_confidence >= 0 AND class_confidence <= 1", name="class_confidence_range"),
    )

    observations: Mapped[list[DeviceObservation]] = relationship(
        back_populates="device", cascade="all, delete-orphan", order_by="DeviceObservation.observed_at"
    )
    ip_history: Mapped[list[IPObservation]] = relationship(
        back_populates="device", cascade="all, delete-orphan", order_by="IPObservation.first_seen"
    )
    interfaces: Mapped[list[Interface]] = relationship(back_populates="device", cascade="all, delete-orphan")


class Interface(Base):
    """Phase 4: device interfaces reported by SNMP/controller integrations."""

    __tablename__ = "interfaces"
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    mac: Mapped[str | None] = mapped_column(String(17))
    description: Mapped[str | None] = mapped_column(String(300))
    source: Mapped[str] = mapped_column(String(32))
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    device: Mapped[Device] = relationship(back_populates="interfaces")


class IPObservation(Base):
    """Address history per device (DHCP changes show as new rows)."""

    __tablename__ = "ip_observations"
    __table_args__ = (UniqueConstraint("device_id", "ip", name="uq_ip_observations_device_ip"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    ip: Mapped[str] = mapped_column(String(45), index=True)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    source: Mapped[str] = mapped_column(String(32))

    device: Mapped[Device] = relationship(back_populates="ip_history")


class DeviceObservation(Base):
    """One sighting of a device in one scan: the evidence for its inventory row."""

    __tablename__ = "device_observations"
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    scan_job_id: Mapped[int | None] = mapped_column(ForeignKey("scan_jobs.id", ondelete="SET NULL"), index=True)
    observed_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    source: Mapped[str] = mapped_column(String(32))
    ip: Mapped[str | None] = mapped_column(String(45))
    mac: Mapped[str | None] = mapped_column(String(17))
    hostname: Mapped[str | None] = mapped_column(String(253))
    vendor: Mapped[str | None] = mapped_column(String(128))
    host_state: Mapped[str] = mapped_column(String(16))
    state_reason: Mapped[str | None] = mapped_column(String(64))
    services: Mapped[list] = mapped_column(JSON, default=list)

    device: Mapped[Device] = relationship(back_populates="observations")


# --------------------------------------------------------------------------- topology


class TopologyEdge(Base):
    """Phase 2/3. An edge only exists if at least one EdgeEvidence row supports it."""

    __tablename__ = "topology_edges"
    __table_args__ = (
        UniqueConstraint("source_device_id", "target_device_id", "relationship_type", name="uq_topology_edges_pair_type"),
        CheckConstraint("confidence >= 0 AND confidence <= 1", name="edge_confidence_range"),
        CheckConstraint("source_device_id <> target_device_id", name="edge_not_self"),
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    source_device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    target_device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    relationship_type: Mapped[str] = mapped_column(String(32))
    verification_state: Mapped[str] = mapped_column(String(16), default=VerificationState.UNVERIFIED)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    first_observed: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_observed: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False)

    evidence: Mapped[list[EdgeEvidence]] = relationship(back_populates="edge", cascade="all, delete-orphan")


class EdgeEvidence(Base):
    __tablename__ = "edge_evidence"
    id: Mapped[int] = mapped_column(primary_key=True)
    edge_id: Mapped[int] = mapped_column(ForeignKey("topology_edges.id", ondelete="CASCADE"), index=True)
    evidence_source: Mapped[str] = mapped_column(String(32))  # lldp, cdp, controller, manual, ...
    observed_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    scan_job_id: Mapped[int | None] = mapped_column(ForeignKey("scan_jobs.id", ondelete="SET NULL"))
    supports: Mapped[bool] = mapped_column(Boolean, default=True)  # False = contradicts the edge
    details: Mapped[dict] = mapped_column(JSON, default=dict)

    edge: Mapped[TopologyEdge] = relationship(back_populates="evidence")


# --------------------------------------------------------------------------- monitoring


class MetricSample(Base):
    """Phase 3."""

    __tablename__ = "metric_samples"
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    metric: Mapped[str] = mapped_column(String(64))
    value: Mapped[float] = mapped_column(Float)
    sampled_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    source: Mapped[str] = mapped_column(String(32))


class LocationAssignment(Base):
    """Phase 5. Manually documented floor of an infrastructure device."""

    __tablename__ = "location_assignments"
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), unique=True)
    floor_id: Mapped[int] = mapped_column(ForeignKey("floors.id", ondelete="CASCADE"), index=True)
    # Optional position inside a room of the building's layout (3D map). Null = floor only.
    room: Mapped[str | None] = mapped_column(String(64))
    x: Mapped[float | None] = mapped_column(Float)
    z: Mapped[float | None] = mapped_column(Float)
    tentative: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    assigned_by: Mapped[str] = mapped_column(String(200))
    assigned_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    notes: Mapped[str | None] = mapped_column(Text)


class DeviceChange(Base):
    """A field change noticed when a scan saw a known device again (Phase 3)."""

    __tablename__ = "device_changes"
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    scan_job_id: Mapped[int | None] = mapped_column(ForeignKey("scan_jobs.id", ondelete="SET NULL"), index=True)
    changed_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    change_type: Mapped[str] = mapped_column(String(32))  # first_seen, ip_changed, hostname_changed, vendor_changed, merged
    old_value: Mapped[str | None] = mapped_column(String(300))
    new_value: Mapped[str | None] = mapped_column(String(300))


class MonitorTarget(Base):
    """A device the operator chose to include in reachability checks (Phase 3)."""

    __tablename__ = "monitor_targets"
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), unique=True)
    added_by: Mapped[str] = mapped_column(String(200))
    added_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_checked_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_state: Mapped[str] = mapped_column(String(24), default="unknown")
    last_ip: Mapped[str | None] = mapped_column(String(45))
    last_rtt_ms: Mapped[float | None] = mapped_column(Float)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)


class AppSetting(Base):
    """Operator-changeable settings (monitoring, retention). Never secrets."""

    __tablename__ = "app_settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict] = mapped_column(JSON, default=dict)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_by: Mapped[str] = mapped_column(String(200))


# --------------------------------------------------------------------------- audit


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    occurred_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(200))
    action: Mapped[str] = mapped_column(String(64), index=True)
    target: Mapped[str | None] = mapped_column(String(200))
    outcome: Mapped[str] = mapped_column(String(16))  # success | denied | error
    details: Mapped[dict] = mapped_column(JSON, default=dict)
