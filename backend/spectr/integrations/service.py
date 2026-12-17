"""Integration configuration, enable rules and applying results.

An integration can only be *enabled* when all of these are true:
  product (kind), API version, endpoint and required options are set;
  credentials are stored; the last connection test succeeded;
  and the operator confirmed the account is read-only.
Changing the endpoint, version, CA file or credentials disables it again.
Collection only runs when an operator presses "Collect now".

Results enter the inventory only for devices whose IP is inside an approved
scope. Links come only from controller associations or LLDP/CDP neighbours.
"""

from __future__ import annotations

import ipaddress
import secrets as pysecrets
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from spectr import audit
from spectr.db.base import utcnow
from spectr.db.models import AppSetting, Device, DeviceChange, DeviceObservation, EdgeEvidence, TopologyEdge
from spectr.discovery.sanitize import clean_text, mac_is_randomized
from spectr.inventory.service import _touch_ip
from spectr.scanning.gate import ActivityGate
from spectr.scope.service import find_covering_scope, is_rfc1918
from spectr.topology.service import add_evidence

from .base import Adapter, AdapterError, CollectResult, FieldSpec
from .catalyst import CatalystAdapter
from .http import HttpError, validate_https_url
from .meraki import MERAKI_HOSTS, MerakiAdapter
from .secrets import SecretStore, SecretStoreError
from .snmp import SnmpAdapter

ADAPTERS: dict[str, type[Adapter]] = {a.kind: a for a in (MerakiAdapter, CatalystAdapter, SnmpAdapter)}
SETTINGS_KEY = "integrations"


class IntegrationError(Exception):
    def __init__(self, code: str, message: str, status: int = 400):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


class IntegrationConfig(BaseModel):
    id: str
    kind: str
    name: str
    endpoint: str
    api_version: str
    options: dict = Field(default_factory=dict)
    ca_file: str | None = None
    read_only_confirmed: bool = False
    enabled: bool = False
    verified_at: str | None = None
    last_test: dict | None = None
    last_collect: dict | None = None
    created_by: str
    created_at: str


def describe_kinds() -> list[dict]:
    def spec(f: FieldSpec) -> dict:
        return {"key": f.key, "label": f.label, "kind": f.kind, "required": f.required, "help": f.help,
                "choices": list(f.choices), "default": f.default}

    return [
        {
            "kind": a.kind, "title": a.title, "description": a.description, "api_versions": list(a.api_versions),
            "default_endpoint": a.default_endpoint, "credential_fields": [spec(f) for f in a.credential_fields],
            "option_fields": [spec(f) for f in a.option_fields], "probes_hotel_network": a.probes_hotel_network,
            "limitations": list(a.limitations),
        }
        for a in ADAPTERS.values()
    ]


# ------------------------------------------------------------------ validation


def _validate_endpoint(kind: str, endpoint: str) -> str:
    endpoint = endpoint.strip()
    if kind == "snmp_lldp_cdp":
        try:
            ip = ipaddress.IPv4Address(endpoint)
        except ValueError:
            raise IntegrationError("bad_endpoint", "Enter the switch's IPv4 address.") from None
        if not is_rfc1918(ipaddress.ip_network(f"{ip}/32")):
            raise IntegrationError("bad_endpoint", "The switch address must be a private (RFC 1918) address.")
        return str(ip)
    try:
        parts = validate_https_url(endpoint)
    except HttpError as e:
        raise IntegrationError(e.code, e.message) from None
    host = parts.hostname.lower()
    if kind == "meraki":
        if host not in MERAKI_HOSTS:
            raise IntegrationError("bad_endpoint", "Use a documented Meraki API host such as https://api.meraki.com/api/v1.")
        if parts.path.rstrip("/") != "/api/v1":
            raise IntegrationError("bad_endpoint", "The Meraki endpoint path must be /api/v1.")
    if kind == "catalyst9800":
        if parts.path not in ("", "/"):
            raise IntegrationError("bad_endpoint", "Enter only https://<controller-address>, without a path.")
        try:
            if not is_rfc1918(ipaddress.ip_network(f"{ipaddress.IPv4Address(host)}/32")):
                raise IntegrationError("bad_endpoint", "The controller address must be private (RFC 1918).")
        except ValueError:
            pass  # a host name is fine
    return endpoint.rstrip("/")


def _validate_options(adapter: type[Adapter], options: dict) -> dict:
    out: dict = {}
    for f in adapter.option_fields:
        v = options.get(f.key, f.default)
        if f.kind == "bool":
            out[f.key] = bool(v)
        elif f.kind == "number":
            try:
                out[f.key] = int(v) if v is not None else None
            except (TypeError, ValueError):
                raise IntegrationError("bad_option", f"{f.label} must be a number.") from None
        elif f.kind == "list":
            items = v if isinstance(v, list) else [x for x in str(v or "").split(",")]
            out[f.key] = [clean_text(str(x), 64) for x in items if clean_text(str(x), 64)][:50]
        else:
            out[f.key] = clean_text(str(v), 120) if v not in (None, "") else None
        if f.required and not out.get(f.key):
            raise IntegrationError("missing_option", f"{f.label} is required.")
    return out


def _validate_ca_file(path: str | None) -> str | None:
    if not path:
        return None
    p = Path(path)
    if not p.is_file() or p.stat().st_size > 1024 * 1024 or p.suffix.lower() not in (".pem", ".crt", ".cer"):
        raise IntegrationError("bad_ca_file", "The CA file must be an existing .pem/.crt/.cer file under 1 MB.")
    return str(p.resolve())


# ------------------------------------------------------------------ service


class IntegrationService:
    def __init__(self, sf: sessionmaker, store: SecretStore, gate: ActivityGate, transport=None, snmp_client_factory=None):
        self._sf = sf
        self.store = store
        self._gate = gate
        self._transport = transport
        self._snmp_factory = snmp_client_factory

    # -- storage
    def _load(self, s: Session) -> list[IntegrationConfig]:
        row = s.get(AppSetting, SETTINGS_KEY)
        return [IntegrationConfig.model_validate(i) for i in (row.value.get("items", []) if row else [])]

    def _save(self, s: Session, items: list[IntegrationConfig], actor: str) -> None:
        row = s.get(AppSetting, SETTINGS_KEY)
        value = {"items": [i.model_dump() for i in items]}
        if row is None:
            s.add(AppSetting(key=SETTINGS_KEY, value=value, updated_by=actor, updated_at=utcnow()))
        else:
            row.value, row.updated_by, row.updated_at = value, actor, utcnow()

    def _get(self, items: list[IntegrationConfig], iid: str) -> IntegrationConfig:
        for i in items:
            if i.id == iid:
                return i
        raise IntegrationError("not_found", "Integration not found.", 404)

    def public(self, cfg: IntegrationConfig) -> dict:
        info = self.store.info(cfg.id)
        a = ADAPTERS[cfg.kind]
        missing = self.missing_for_enable(cfg, info["credential_set"])
        return {**cfg.model_dump(), **info, "title": a.title, "can_enable": not missing, "missing_for_enable": missing}

    def missing_for_enable(self, cfg: IntegrationConfig, credential_set: bool) -> list[str]:
        missing = []
        if not cfg.api_version:
            missing.append("API version")
        if not cfg.endpoint:
            missing.append("endpoint")
        if not credential_set:
            missing.append("credentials")
        if not cfg.verified_at:
            missing.append("a successful connection test")
        if not cfg.read_only_confirmed:
            missing.append("confirmation that the account is read-only")
        return missing

    def list(self) -> list[dict]:
        with self._sf() as s:
            return [self.public(c) for c in self._load(s)]

    def create(self, kind: str, name: str, endpoint: str, api_version: str, options: dict, ca_file: str | None, actor: str) -> dict:
        adapter = ADAPTERS.get(kind)
        if adapter is None:
            raise IntegrationError("bad_kind", "Unknown integration type.")
        if api_version not in adapter.api_versions:
            raise IntegrationError("bad_version", f"Choose one of: {', '.join(adapter.api_versions)}.")
        cfg = IntegrationConfig(
            id=pysecrets.token_hex(6), kind=kind, name=clean_text(name, 80) or adapter.title,
            endpoint=_validate_endpoint(kind, endpoint), api_version=api_version,
            options=_validate_options(adapter, options), ca_file=_validate_ca_file(ca_file),
            created_by=actor, created_at=utcnow().isoformat(),
        )
        with self._sf() as s:
            items = self._load(s)
            if len(items) >= 20:
                raise IntegrationError("too_many", "At most 20 integrations can be configured.")
            items.append(cfg)
            self._save(s, items, actor)
            audit.record(s, actor, "integration.create", "success", cfg.name, {"id": cfg.id, "kind": kind, "endpoint": cfg.endpoint})
            s.commit()
        return self.public(cfg)

    def update(self, iid: str, *, name, endpoint, api_version, options, ca_file, actor) -> dict:
        with self._sf() as s:
            items = self._load(s)
            cfg = self._get(items, iid)
            adapter = ADAPTERS[cfg.kind]
            if api_version not in adapter.api_versions:
                raise IntegrationError("bad_version", f"Choose one of: {', '.join(adapter.api_versions)}.")
            new_endpoint = _validate_endpoint(cfg.kind, endpoint)
            new_ca = _validate_ca_file(ca_file)
            new_opts = _validate_options(adapter, options)
            connection_changed = (new_endpoint, api_version, new_ca) != (cfg.endpoint, cfg.api_version, cfg.ca_file)
            cfg.name = clean_text(name, 80) or cfg.name
            cfg.endpoint, cfg.api_version, cfg.ca_file, cfg.options = new_endpoint, api_version, new_ca, new_opts
            if connection_changed:
                cfg.enabled, cfg.verified_at = False, None
            self._save(s, items, actor)
            audit.record(s, actor, "integration.update", "success", cfg.name,
                         {"id": iid, "connection_changed": connection_changed, "endpoint": cfg.endpoint})
            s.commit()
            return self.public(cfg)

    def set_credentials(self, iid: str, values: dict[str, str], actor: str) -> dict:
        with self._sf() as s:
            items = self._load(s)
            cfg = self._get(items, iid)
            allowed = {f.key for f in ADAPTERS[cfg.kind].credential_fields}
            unknown = set(values) - allowed
            if unknown:
                raise IntegrationError("bad_credentials", "Unexpected credential fields.")
            try:
                self.store.set(iid, {k: v for k, v in values.items() if v})
            except SecretStoreError as e:
                raise IntegrationError("credentials_failed", str(e)) from None
            cfg.enabled, cfg.verified_at = False, None  # rotation requires a fresh test
            self._save(s, items, actor)
            audit.record(s, actor, "integration.credentials_set", "success", cfg.name, {"id": iid, "fields": sorted(k for k, v in values.items() if v)})
            s.commit()
            return self.public(cfg)

    def delete_credentials(self, iid: str, actor: str) -> dict:
        with self._sf() as s:
            items = self._load(s)
            cfg = self._get(items, iid)
            self.store.delete(iid)
            cfg.enabled, cfg.verified_at = False, None
            self._save(s, items, actor)
            audit.record(s, actor, "integration.credentials_delete", "success", cfg.name, {"id": iid})
            s.commit()
            return self.public(cfg)

    def delete(self, iid: str, actor: str) -> None:
        with self._sf() as s:
            items = self._load(s)
            cfg = self._get(items, iid)
            self.store.delete(iid)
            self._save(s, [i for i in items if i.id != iid], actor)
            audit.record(s, actor, "integration.delete", "success", cfg.name, {"id": iid})
            s.commit()

    def set_enabled(self, iid: str, enabled: bool, read_only_confirmed: bool, actor: str) -> dict:
        with self._sf() as s:
            items = self._load(s)
            cfg = self._get(items, iid)
            if enabled:
                if read_only_confirmed:
                    cfg.read_only_confirmed = True
                missing = self.missing_for_enable(cfg, self.store.info(iid)["credential_set"])
                if missing:
                    audit.record(s, actor, "integration.enable", "denied", cfg.name, {"id": iid, "missing": missing})
                    s.commit()
                    raise IntegrationError("not_ready", "Cannot enable yet. Missing: " + ", ".join(missing) + ".")
            cfg.enabled = enabled
            self._save(s, items, actor)
            audit.record(s, actor, "integration.enable" if enabled else "integration.disable", "success", cfg.name, {"id": iid})
            s.commit()
            return self.public(cfg)

    # -- running
    def _adapter(self, s: Session, cfg: IntegrationConfig) -> Adapter:
        try:
            secrets = self.store.get(cfg.id)
        except SecretStoreError as e:
            raise IntegrationError("credentials_failed", str(e)) from None
        if not secrets:
            raise IntegrationError("no_credentials", "No credentials are stored for this integration.")
        cls = ADAPTERS[cfg.kind]
        opts = {**cfg.options, "_api_version": cfg.api_version}
        if cls is SnmpAdapter:
            if find_covering_scope(s, ipaddress.ip_network(f"{cfg.endpoint}/32")) is None:
                raise IntegrationError("not_approved", "The switch address is not inside an approved scope.")
            return SnmpAdapter(cfg.endpoint, opts, secrets, cfg.ca_file, client_factory=self._snmp_factory)
        return cls(cfg.endpoint, opts, secrets, cfg.ca_file, transport=self._transport)

    def _with_gate(self, fn):
        if not self._gate.try_acquire("integration"):
            raise IntegrationError("busy", "A scan or monitoring check is running. Try again shortly.", 409)
        try:
            return fn()
        finally:
            self._gate.release("integration")

    def test(self, iid: str, actor: str) -> dict:
        with self._sf() as s:
            items = self._load(s)
            cfg = self._get(items, iid)
            adapter = self._adapter(s, cfg)
            try:
                message = self._with_gate(adapter.test)
                ok = True
            except (AdapterError, HttpError) as e:
                message, ok = e.message, False
            now = utcnow().isoformat()
            cfg.last_test = {"ok": ok, "message": message, "at": now}
            cfg.verified_at = now if ok else None
            if not ok:
                cfg.enabled = False
            self._save(s, items, actor)
            audit.record(s, actor, "integration.test", "success" if ok else "error", cfg.name, {"id": iid, "message": message})
            s.commit()
            return self.public(cfg)

    def collect(self, iid: str, actor: str) -> dict:
        with self._sf() as s:
            items = self._load(s)
            cfg = self._get(items, iid)
            if not cfg.enabled:
                raise IntegrationError("not_enabled", "Enable the integration before collecting data.")
            adapter = self._adapter(s, cfg)
            try:
                result: CollectResult = self._with_gate(adapter.collect)
            except (AdapterError, HttpError) as e:
                cfg.last_collect = {"ok": False, "message": e.message, "at": utcnow().isoformat()}
                self._save(s, items, actor)
                audit.record(s, actor, "integration.collect", "error", cfg.name, {"id": iid, "message": e.message})
                s.commit()
                return self.public(cfg)
            summary = apply_result(s, result, cfg, utcnow())
            cfg.last_collect = {"ok": True, "complete": result.complete, "warnings": result.warnings[:20],
                                "summary": summary, "at": utcnow().isoformat()}
            self._save(s, items, actor)
            audit.record(s, actor, "integration.collect", "success", cfg.name, {"id": iid, **summary})
            s.commit()
            return self.public(cfg)


# ------------------------------------------------------------------ applying results


def _in_scope(s: Session, ip: str | None) -> bool:
    return bool(ip) and find_covering_scope(s, ipaddress.ip_network(f"{ip}/32")) is not None


def _upsert(s: Session, mac: str, ip: str, now: datetime, source: str, *, name=None, hostname=None, vendor=None,
            cls=None, conf=0.0, reason=None) -> Device:
    key = f"mac:{mac}"
    d = s.scalar(select(Device).where(Device.identity_key == key))
    if d is None:
        d = Device(identity_key=key, identity_basis="mac", mac=mac, mac_randomized=mac_is_randomized(mac),
                   first_seen=now, last_seen=now, last_ip=ip)
        s.add(d)
        s.flush()
        s.add(DeviceChange(device_id=d.id, changed_at=now, change_type="first_seen", new_value=ip))
    elif d.last_ip and d.last_ip != ip:
        s.add(DeviceChange(device_id=d.id, changed_at=now, change_type="ip_changed", old_value=d.last_ip, new_value=ip))
    d.last_ip = ip
    d.last_seen = max(d.last_seen, now)
    d.display_name = d.display_name or name
    d.hostname = d.hostname or hostname
    d.vendor = d.vendor or vendor
    if cls and d.class_source != "manual" and (conf > (d.class_confidence or 0) or d.device_class in ("network_equipment", "unknown", "client_device")):
        d.device_class, d.class_confidence, d.class_reason = cls, conf, (reason or "")[:300]
    _touch_ip(s, d, ip, now)
    s.add(DeviceObservation(device_id=d.id, observed_at=now, source=source, ip=ip, mac=mac, hostname=hostname or name,
                            vendor=vendor, host_state="reported", state_reason="integration", services=[]))
    s.flush()
    return d


def apply_result(s: Session, result: CollectResult, cfg: IntegrationConfig, now: datetime) -> dict:
    title = ADAPTERS[cfg.kind].title
    c = {k: 0 for k in ("infrastructure", "clients", "associations", "contradictions", "links",
                        "unmatched_neighbors", "skipped_outside_scope", "skipped_no_mac")}
    by_ref: dict[str, Device] = {}

    for inf in result.infrastructure:
        if not inf.mac:
            c["skipped_no_mac"] += 1
            continue
        if not _in_scope(s, inf.ip):
            c["skipped_outside_scope"] += 1
            continue
        cls = {"access_point": "access_point", "switch": "switch", "router": "router"}.get(inf.role, "network_equipment")
        d = _upsert(s, inf.mac, inf.ip, now, cfg.kind, name=inf.name, vendor="Cisco", cls=cls, conf=0.95,
                    reason=f"Reported by {title} as {inf.model or inf.role.replace('_', ' ')}")
        by_ref[inf.mac] = d
        if inf.ref:
            by_ref[inf.ref] = d
        c["infrastructure"] += 1

    if cfg.options.get("include_clients"):
        for cl in result.clients:
            if not cl.connected:
                continue
            if not _in_scope(s, cl.ip):
                c["skipped_outside_scope"] += 1
                continue
            client = _upsert(s, cl.mac, cl.ip, now, cfg.kind, hostname=cl.hostname, cls="client_device", conf=0.3,
                             reason=f"Reported as a wireless client by {title}")
            c["clients"] += 1
            ap = by_ref.get(cl.ap_ref or "")
            if ap is None or ap.id == client.id:
                continue
            add_evidence(s, ap.id, client.id, "wireless_association", "controller", now,
                         {"ssid": cl.ssid, "integration": cfg.name, "ap": cl.ap_ref})
            c["associations"] += 1
            # The client is no longer on any other AP: record that as contradicting evidence.
            for old in s.scalars(select(TopologyEdge).where(
                TopologyEdge.target_device_id == client.id, TopologyEdge.relationship_type == "wireless_association",
                TopologyEdge.source_device_id != ap.id,
            )).all():
                latest = s.scalar(select(EdgeEvidence).where(EdgeEvidence.edge_id == old.id).order_by(EdgeEvidence.observed_at.desc()).limit(1))
                if latest is not None and latest.supports:
                    add_evidence(s, old.source_device_id, client.id, "wireless_association", "controller", now,
                                 {"note": "Controller now reports this client on a different AP", "integration": cfg.name}, supports=False)
                    c["contradictions"] += 1

    for n in result.neighbors:
        local = s.scalar(select(Device).where(Device.identity_key == f"mac:{n.local_mac}")) if n.local_mac else None
        remote = s.scalar(select(Device).where(Device.identity_key == f"mac:{n.remote_mac}")) if n.remote_mac else None
        if remote is None and n.remote_name:
            matches = s.scalars(select(Device).where(
                (func.lower(Device.display_name) == n.remote_name.lower()) | (func.lower(Device.hostname) == n.remote_name.lower())
            ).limit(2)).all()
            remote = matches[0] if len(matches) == 1 else None
        if local is None or remote is None or local.id == remote.id:
            c["unmatched_neighbors"] += 1
            continue
        add_evidence(s, local.id, remote.id, "physical_link", n.protocol, now,
                     {"local_port": n.local_port, "remote_port": n.remote_port, "remote_name": n.remote_name,
                      "remote_ip": n.remote_ip, "integration": cfg.name})  # IP is shown as evidence, never used to match
        c["links"] += 1
    return c
