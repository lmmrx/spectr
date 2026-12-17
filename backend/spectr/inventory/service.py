"""Turn parsed scan results into inventory records.

Identity rules (conservative, see docs/ARCHITECTURE.md):
1. MAC present            -> ``mac:<MAC>``
2. no MAC, hostname       -> ``ip-host:<ip>|<hostname>``
3. neither                -> ``ip:<ip>`` placeholder, labelled unconfirmed
A device is never merged into another on IP address alone, and IP-only
placeholders are never folded into MAC-identified devices automatically.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from spectr.db.models import Device, DeviceChange, DeviceObservation, IdentityBasis, IPObservation, ScanJob
from spectr.discovery.nmap_parser import HostResult
from spectr.discovery.sanitize import mac_is_randomized

from .classify import classify

SOURCE_NMAP = "nmap"


def identity_for(host: HostResult) -> tuple[str, IdentityBasis]:
    if host.mac:
        return f"mac:{host.mac}", IdentityBasis.MAC
    if host.hostname:
        return f"ip-host:{host.ip}|{host.hostname}", IdentityBasis.IP_HOSTNAME
    return f"ip:{host.ip}", IdentityBasis.IP_ONLY


def apply_classification(device: Device, open_ports: set[int] | None = None) -> None:
    """Recompute the automatic type. A type set by an operator is never overwritten."""
    if device.class_source == "manual":
        return
    c = classify(device.vendor, device.hostname or device.display_name, bool(device.mac_randomized), open_ports or set(),
                 is_gateway=device.seen_as_gateway_at is not None)
    device.device_class, device.class_confidence, device.class_reason = c.device_class, c.confidence, c.reason


def reclassify_all(session: Session) -> int:
    """Re-run the classifier for every automatically typed device (e.g. after rules improve)."""
    n = 0
    for device in session.scalars(select(Device).where(Device.class_source != "manual")):
        latest = session.scalar(
            select(DeviceObservation).where(DeviceObservation.device_id == device.id)
            .order_by(DeviceObservation.observed_at.desc()).limit(1)
        )
        ports = {s["port"] for s in (latest.services if latest else []) if s.get("state") == "open"}
        before = (device.device_class, device.class_confidence)
        apply_classification(device, ports)
        n += before != (device.device_class, device.class_confidence)
    return n


def record_scan_results(
    session: Session, job: ScanJob, hosts: list[HostResult], observed_at: datetime, gateways: set[str] | frozenset = frozenset()
) -> int:
    """Store observations for hosts that responded. Returns the number recorded.

    Hosts that did not respond are not recorded: not responding is not proof of
    being offline. ``gateways`` are this computer's default gateways at scan time.
    """
    seen: set[tuple[str, str | None]] = set()
    count = 0
    for host in hosts:
        if host.state != "up":
            continue
        dedupe = (host.ip, host.mac)
        if dedupe in seen:
            continue
        seen.add(dedupe)

        key, basis = identity_for(host)
        device = session.scalar(select(Device).where(Device.identity_key == key))
        changes: list[tuple[str, str | None, str | None]] = []
        if device is None:
            device = Device(
                identity_key=key,
                identity_basis=basis,
                mac=host.mac,
                mac_randomized=bool(host.mac and mac_is_randomized(host.mac)),
                first_seen=observed_at,
                last_seen=observed_at,
            )
            session.add(device)
            changes.append(("first_seen", None, host.ip))
        else:
            if device.last_ip and device.last_ip != host.ip:
                changes.append(("ip_changed", device.last_ip, host.ip))
            if host.hostname and device.hostname and host.hostname != device.hostname:
                changes.append(("hostname_changed", device.hostname, host.hostname))
            if host.vendor and device.vendor and host.vendor != device.vendor:
                changes.append(("vendor_changed", device.vendor, host.vendor))
        device.last_seen = max(device.last_seen, observed_at)
        device.last_ip = host.ip
        if host.hostname:
            device.hostname = host.hostname
        if host.vendor:
            device.vendor = host.vendor

        if host.ip in gateways:
            device.seen_as_gateway_at = observed_at
        apply_classification(device, {s.port for s in host.services if s.state == "open"})

        session.flush()
        for change_type, old, new in changes:
            session.add(
                DeviceChange(
                    device_id=device.id, scan_job_id=job.id, changed_at=observed_at,
                    change_type=change_type, old_value=old, new_value=new,
                )
            )
        _touch_ip(session, device, host.ip, observed_at)
        session.add(
            DeviceObservation(
                device_id=device.id,
                scan_job_id=job.id,
                observed_at=observed_at,
                source=SOURCE_NMAP,
                ip=host.ip,
                mac=host.mac,
                hostname=host.hostname,
                vendor=host.vendor,
                host_state=host.state,
                state_reason=host.reason,
                services=[
                    {"protocol": s.protocol, "port": s.port, "state": s.state, "name": s.name} for s in host.services
                ],
            )
        )
        count += 1
    session.flush()
    return count


def _touch_ip(session: Session, device: Device, ip: str, at: datetime) -> None:
    row = session.scalar(select(IPObservation).where(IPObservation.device_id == device.id, IPObservation.ip == ip))
    if row is None:
        session.add(IPObservation(device_id=device.id, ip=ip, first_seen=at, last_seen=at, source=SOURCE_NMAP))
    else:
        row.last_seen = max(row.last_seen, at)


def identity_note(device: Device) -> str:
    if device.identity_basis == IdentityBasis.MAC:
        if device.mac_randomized:
            return "Identified by a randomized MAC; the same physical device may appear under a new MAC later."
        return "Identified by MAC address."
    if device.identity_basis == IdentityBasis.IP_HOSTNAME:
        return "No MAC visible; tracked by IP address plus hostname. Identity unconfirmed."
    return "No MAC or hostname visible; tracked by IP address only. Identity unconfirmed; may be different devices over time."
