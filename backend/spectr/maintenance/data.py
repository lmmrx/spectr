"""Export, deletion and manual merge of inventory data."""

from __future__ import annotations

import csv
import io
from datetime import datetime

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from spectr import __version__
from spectr.db.models import (
    AuditEvent,
    Device,
    DeviceChange,
    DeviceObservation,
    EdgeEvidence,
    Interface,
    IPObservation,
    LocationAssignment,
    MetricSample,
    MonitorTarget,
    ScanJob,
    Subnet,
    TopologyEdge,
)

EXPORT_SECTIONS = ("devices", "ip_history", "observations", "changes", "scans", "scopes", "topology", "metrics", "audit")


class DataError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _row(obj, skip: tuple[str, ...] = ()) -> dict:
    out = {}
    for col in obj.__table__.columns:
        if col.key in skip:
            continue
        v = getattr(obj, col.key)
        out[col.key] = v.isoformat() if isinstance(v, datetime) else v
    return out


def export_json(session: Session, sections: list[str], now: datetime) -> dict:
    data: dict = {
        "exported_at": now.isoformat(),
        "spectr_version": __version__,
        "notice": "Contains internal network details. Store and share it as sensitive information.",
    }
    q = lambda model, order: [_row(r) for r in session.scalars(select(model).order_by(order))]
    if "devices" in sections:
        data["devices"] = [_row(d, skip=("identity_key",)) for d in session.scalars(select(Device).order_by(Device.id))]
    if "ip_history" in sections:
        data["ip_history"] = q(IPObservation, IPObservation.id)
    if "observations" in sections:
        data["observations"] = q(DeviceObservation, DeviceObservation.id)
    if "changes" in sections:
        data["changes"] = q(DeviceChange, DeviceChange.id)
    if "scans" in sections:
        data["scans"] = q(ScanJob, ScanJob.id)
    if "scopes" in sections:
        data["scopes"] = q(Subnet, Subnet.id)
    if "topology" in sections:
        data["topology_edges"] = q(TopologyEdge, TopologyEdge.id)
        data["edge_evidence"] = q(EdgeEvidence, EdgeEvidence.id)
    if "metrics" in sections:
        data["metric_samples"] = q(MetricSample, MetricSample.id)
    if "audit" in sections:
        data["audit_events"] = q(AuditEvent, AuditEvent.id)
    return data


CSV_COLUMNS = ["id", "display_name", "hostname", "last_ip", "mac", "mac_randomized", "vendor", "device_class",
               "class_confidence", "identity_basis", "first_seen", "last_seen"]


def _csv_safe(value) -> str:
    """Prevent spreadsheet formula injection from network-supplied strings."""
    text = "" if value is None else (value.isoformat() if isinstance(value, datetime) else str(value))
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def export_devices_csv(session: Session) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(CSV_COLUMNS)
    for d in session.scalars(select(Device).order_by(Device.id)):
        w.writerow([_csv_safe(getattr(d, c)) for c in CSV_COLUMNS])
    return buf.getvalue()


def delete_device(session: Session, device_id: int) -> Device:
    d = session.get(Device, device_id)
    if d is None:
        raise DataError("not_found", "Device not found.")
    session.execute(delete(Device).where(Device.id == device_id))
    session.expunge(d)
    return d


def erase_inventory(session: Session) -> dict[str, int]:
    """Delete all discovered data. Keeps approved scopes, settings and the audit log."""
    counts = {}
    for name, model in (
        ("edge_evidence", EdgeEvidence), ("topology_edges", TopologyEdge), ("metric_samples", MetricSample),
        ("device_changes", DeviceChange), ("monitor_targets", MonitorTarget), ("location_assignments", LocationAssignment),
        ("observations", DeviceObservation), ("ip_history", IPObservation), ("interfaces", Interface),
        ("devices", Device), ("scan_jobs", ScanJob),
    ):
        counts[name] = session.execute(delete(model)).rowcount or 0
    return counts


def merge_devices(session: Session, source_id: int, target_id: int, now: datetime) -> Device:
    """Operator-confirmed merge: move all records of ``source`` onto ``target``, then delete ``source``.

    Never done automatically. Refuses to merge two devices with different known MACs.
    """
    if source_id == target_id:
        raise DataError("same_device", "Choose two different devices.")
    src, dst = session.get(Device, source_id), session.get(Device, target_id)
    if src is None or dst is None:
        raise DataError("not_found", "Device not found.")
    if src.mac and dst.mac and src.mac != dst.mac:
        raise DataError("mac_conflict", "Both devices have different MAC addresses; they are not the same device.")

    for model in (DeviceObservation, MetricSample, DeviceChange, Interface):
        session.execute(update(model).where(model.device_id == source_id).values(device_id=target_id))

    for ip in session.scalars(select(IPObservation).where(IPObservation.device_id == source_id)).all():
        existing = session.scalar(select(IPObservation).where(IPObservation.device_id == target_id, IPObservation.ip == ip.ip))
        if existing:
            existing.first_seen = min(existing.first_seen, ip.first_seen)
            existing.last_seen = max(existing.last_seen, ip.last_seen)
            session.delete(ip)
        else:
            ip.device_id = target_id

    for e in session.scalars(
        select(TopologyEdge).where((TopologyEdge.source_device_id == source_id) | (TopologyEdge.target_device_id == source_id))
    ).all():
        new_s = target_id if e.source_device_id == source_id else e.source_device_id
        new_t = target_id if e.target_device_id == source_id else e.target_device_id
        if new_s == new_t:  # edge between the two merged devices
            session.delete(e)
            continue
        twin = session.scalar(
            select(TopologyEdge).where(
                TopologyEdge.source_device_id == new_s,
                TopologyEdge.target_device_id == new_t,
                TopologyEdge.relationship_type == e.relationship_type,
            )
        )
        if twin:
            session.execute(update(EdgeEvidence).where(EdgeEvidence.edge_id == e.id).values(edge_id=twin.id))
            twin.first_observed = min(twin.first_observed, e.first_observed)
            twin.last_observed = max(twin.last_observed, e.last_observed)
            session.delete(e)
        else:
            e.source_device_id, e.target_device_id = new_s, new_t

    if session.scalar(select(MonitorTarget).where(MonitorTarget.device_id == target_id)):
        session.execute(delete(MonitorTarget).where(MonitorTarget.device_id == source_id))
    else:
        session.execute(update(MonitorTarget).where(MonitorTarget.device_id == source_id).values(device_id=target_id))
    if session.scalar(select(LocationAssignment).where(LocationAssignment.device_id == target_id)):
        session.execute(delete(LocationAssignment).where(LocationAssignment.device_id == source_id))
    else:
        session.execute(update(LocationAssignment).where(LocationAssignment.device_id == source_id).values(device_id=target_id))

    # Keep the stronger identity: MAC beats IP+hostname beats IP only.
    strength = {"mac": 3, "ip_hostname": 2, "ip_only": 1}
    adopt_identity = strength.get(src.identity_basis, 0) > strength.get(dst.identity_basis, 0)
    src_key, src_basis, src_mac, src_rand = src.identity_key, src.identity_basis, src.mac, src.mac_randomized

    dst.first_seen = min(dst.first_seen, src.first_seen)
    if src.last_seen > dst.last_seen:
        dst.last_seen, dst.last_ip = src.last_seen, src.last_ip
    dst.hostname = dst.hostname or src.hostname
    dst.vendor = dst.vendor or src.vendor
    label = src.hostname or src.last_ip or f"device {src.id}"
    session.add(DeviceChange(device_id=target_id, changed_at=now, change_type="merged", old_value=f"#{src.id} {label}"[:300], new_value=None))
    session.flush()
    session.execute(delete(Device).where(Device.id == source_id))
    session.expire_all()
    dst = session.get(Device, target_id)
    if adopt_identity:
        dst.identity_key, dst.identity_basis = src_key, src_basis
        dst.mac, dst.mac_randomized = src_mac, src_rand
    session.flush()
    return dst
