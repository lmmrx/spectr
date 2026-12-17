from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from spectr.db.models import ScanType


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


# ---------------------------------------------------------------- requests


class ScopeApproveRequest(Strict):
    cidr: str = Field(min_length=9, max_length=18)
    confirm_cidr: str = Field(min_length=9, max_length=18)
    label: str = Field(min_length=1, max_length=120)
    notes: str | None = Field(default=None, max_length=1000)
    operator_label: str | None = Field(default=None, max_length=80)


class ScopeRevokeRequest(Strict):
    operator_label: str | None = Field(default=None, max_length=80)


class ScanPreviewRequest(Strict):
    target: str = Field(min_length=9, max_length=18)
    scan_type: ScanType = ScanType.HOST_DISCOVERY
    interface_name: str | None = Field(default=None, max_length=200)


class ScanStartRequest(Strict):
    preview_token: str = Field(min_length=20, max_length=4000)
    confirmed_target: str = Field(min_length=9, max_length=18)
    operator_label: str | None = Field(default=None, max_length=80)


class OperatorRequest(Strict):
    operator_label: str | None = Field(default=None, max_length=80)


# ---------------------------------------------------------------- responses


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class ScopeOut(ORM):
    id: int
    cidr: str
    label: str
    scope_status: str
    approved_by: str
    approved_at: datetime
    revoked_by: str | None
    revoked_at: datetime | None
    notes: str | None
    address_count: int = 0


class ScopeRef(BaseModel):
    id: int
    cidr: str
    label: str


class ScanPreviewOut(BaseModel):
    preview_token: str
    expires_at: datetime
    target: str
    address_count: int
    scan_type: str
    interface_name: str | None
    local_address: str | None
    scope: ScopeRef
    nmap_command: list[str]
    warnings: list[str]
    confirmation_instruction: str


class ScanJobOut(ORM):
    id: int
    target_cidr: str
    scope_id: int | None
    scan_type: str
    status: str
    results_complete: bool
    initiated_by: str
    interface_name: str | None
    local_address: str | None
    address_count: int
    nmap_args: list[str]
    nmap_version: str | None
    requested_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    hosts_seen: int
    message: str | None


class DeviceOut(ORM):
    id: int
    identity_basis: str
    display_name: str | None
    mac: str | None
    mac_randomized: bool
    hostname: str | None
    vendor: str | None
    device_class: str
    class_confidence: float
    class_reason: str | None
    class_source: str = "auto"
    last_ip: str | None
    first_seen: datetime
    last_seen: datetime
    is_demo: bool


class ObservationOut(ORM):
    id: int
    scan_job_id: int | None
    observed_at: datetime
    source: str
    ip: str | None
    mac: str | None
    hostname: str | None
    vendor: str | None
    host_state: str
    state_reason: str | None
    services: list[dict]


class IPObservationOut(ORM):
    ip: str
    first_seen: datetime
    last_seen: datetime
    source: str


class ChangeOut(ORM):
    id: int
    device_id: int
    scan_job_id: int | None
    changed_at: datetime
    change_type: str
    old_value: str | None
    new_value: str | None


class DeviceDetailOut(DeviceOut):
    identity_note: str
    why_listed: str
    ip_history: list[IPObservationOut]
    observations: list[ObservationOut]
    changes: list[ChangeOut] = []
    monitored: bool = False
    location: dict | None = None


class Page(BaseModel):
    total: int
    limit: int
    offset: int


class DevicePage(Page):
    items: list[DeviceOut]


class ScanPage(Page):
    items: list[ScanJobOut]


class AuditOut(ORM):
    id: int
    occurred_at: datetime
    actor: str
    action: str
    target: str | None
    outcome: str
    details: dict


class AuditPage(Page):
    items: list[AuditOut]


class ChangePage(Page):
    items: list[ChangeOut]
