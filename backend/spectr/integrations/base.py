"""Common types for read-only integrations.

Adapters only *read*. They return plain data; ``service.apply_result`` decides
what enters the inventory, and only as evidence-backed records.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class InfraDevice:
    mac: str | None
    ip: str | None
    name: str | None
    model: str | None
    role: str  # access_point | switch | router | other
    ref: str | None = None  # controller-side id (serial, AP name) used to link clients


@dataclass
class ClientSeen:
    mac: str
    ip: str | None
    hostname: str | None
    ap_ref: str | None  # matches InfraDevice.ref or InfraDevice.mac
    ssid: str | None
    connected: bool  # currently associated according to the controller


@dataclass
class Neighbor:
    protocol: str  # lldp | cdp
    local_mac: str | None
    local_port: str | None
    remote_mac: str | None
    remote_name: str | None
    remote_ip: str | None
    remote_port: str | None


@dataclass
class CollectResult:
    infrastructure: list[InfraDevice] = field(default_factory=list)
    clients: list[ClientSeen] = field(default_factory=list)
    neighbors: list[Neighbor] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    complete: bool = True


@dataclass(frozen=True)
class FieldSpec:
    key: str
    label: str
    kind: str = "text"  # text | secret | bool | number | choice | list
    required: bool = False
    help: str = ""
    choices: tuple[str, ...] = ()
    default: Any = None


class AdapterError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class Adapter(ABC):
    kind: str
    title: str
    description: str
    api_versions: tuple[str, ...]
    credential_fields: tuple[FieldSpec, ...]
    option_fields: tuple[FieldSpec, ...] = ()
    default_endpoint: str | None = None
    probes_hotel_network: bool = False  # True when it sends packets to hotel devices (SNMP)
    limitations: tuple[str, ...] = ()

    def __init__(self, endpoint: str, options: dict, secrets: dict[str, str], ca_file: str | None = None, transport=None):
        self.endpoint = endpoint
        self.options = options
        self.secrets = secrets
        self.ca_file = ca_file
        self.transport = transport

    @abstractmethod
    def test(self) -> str:
        """Read one harmless resource to prove access. Returns a short description."""

    @abstractmethod
    def collect(self) -> CollectResult:
        """Read inventory/topology data. Never writes."""
