from datetime import datetime, timedelta, UTC

import pytest
from sqlalchemy import func, select

from spectr.db.models import Device, DeviceObservation, IdentityBasis, IPObservation, ScanJob
from spectr.db.session import make_engine, make_session_factory, run_migrations
from spectr.discovery.nmap_parser import HostResult, ServiceResult
from spectr.inventory.service import record_scan_results

T0 = datetime(2026, 10, 1, 12, 0, tzinfo=UTC)


@pytest.fixture
def db(settings):
    settings.data_dir.mkdir(parents=True)
    run_migrations(settings.resolved_database_url)
    engine = make_engine(settings.resolved_database_url)
    with make_session_factory(engine)() as s:
        yield s
    engine.dispose()


def _job(db, n=1):
    job = ScanJob(target_cidr="192.168.10.0/24", scan_type="host_discovery", initiated_by="t", address_count=256)
    db.add(job)
    db.flush()
    return job


def _count(db, model):
    return db.scalar(select(func.count()).select_from(model))


def test_duplicate_hosts_in_one_scan_recorded_once(db):
    h = HostResult(ip="192.168.10.1", state="up", mac="00:1A:2B:3C:4D:5E")
    assert record_scan_results(db, _job(db), [h, h], T0) == 1
    assert _count(db, Device) == 1 and _count(db, DeviceObservation) == 1


def test_changing_ip_same_mac_is_one_device_with_history(db):
    mac = "00:1A:2B:3C:4D:5E"
    record_scan_results(db, _job(db), [HostResult(ip="192.168.10.20", state="up", mac=mac)], T0)
    record_scan_results(db, _job(db), [HostResult(ip="192.168.10.33", state="up", mac=mac)], T0 + timedelta(days=1))
    devices = db.scalars(select(Device)).all()
    assert len(devices) == 1
    d = devices[0]
    assert d.last_ip == "192.168.10.33" and d.identity_basis == IdentityBasis.MAC
    assert sorted(i.ip for i in d.ip_history) == ["192.168.10.20", "192.168.10.33"]
    assert d.first_seen == T0 and d.last_seen == T0 + timedelta(days=1)


def test_ip_reuse_by_different_mac_is_not_merged(db):
    record_scan_results(db, _job(db), [HostResult(ip="192.168.10.20", state="up", mac="00:11:11:11:11:11")], T0)
    record_scan_results(db, _job(db), [HostResult(ip="192.168.10.20", state="up", mac="00:22:22:22:22:22")], T0)
    assert _count(db, Device) == 2


def test_missing_mac_never_merged_with_mac_device(db):
    record_scan_results(db, _job(db), [HostResult(ip="192.168.10.20", state="up", mac="00:11:11:11:11:11")], T0)
    record_scan_results(db, _job(db), [HostResult(ip="192.168.10.20", state="up")], T0)
    devices = {d.identity_basis: d for d in db.scalars(select(Device))}
    assert set(devices) == {IdentityBasis.MAC, IdentityBasis.IP_ONLY}


def test_ip_only_with_different_hostnames_are_separate(db):
    record_scan_results(db, _job(db), [HostResult(ip="192.168.10.40", state="up", hostname="pc-a")], T0)
    record_scan_results(db, _job(db), [HostResult(ip="192.168.10.40", state="up", hostname="pc-b")], T0)
    assert _count(db, Device) == 2
    assert {d.identity_basis for d in db.scalars(select(Device))} == {IdentityBasis.IP_HOSTNAME}


def test_randomized_mac_flagged_and_classified_cautiously(db):
    record_scan_results(db, _job(db), [HostResult(ip="192.168.10.21", state="up", mac="DA:A1:19:00:00:01")], T0)
    d = db.scalar(select(Device))
    assert d.mac_randomized and d.device_class == "phone" and d.class_confidence <= 0.5


def test_down_hosts_not_recorded(db):
    assert record_scan_results(db, _job(db), [HostResult(ip="192.168.10.9", state="down")], T0) == 0
    assert _count(db, Device) == 0


def test_classification_combines_signals_with_cap(db):
    h = HostResult(
        ip="192.168.10.60", state="up", mac="00:80:77:00:00:01", vendor="Brother Industries",
        services=[ServiceResult("tcp", 9100, "open", "jetdirect")],
    )
    record_scan_results(db, _job(db), [h], T0)
    d = db.scalar(select(Device))
    assert d.device_class == "printer" and 0.5 < d.class_confidence <= 0.8
    assert db.scalar(select(DeviceObservation)).services[0]["port"] == 9100


def test_ip_observation_unique_per_device(db):
    h = HostResult(ip="192.168.10.20", state="up", mac="00:11:11:11:11:11")
    record_scan_results(db, _job(db), [h], T0)
    record_scan_results(db, _job(db), [h], T0 + timedelta(hours=1))
    assert _count(db, IPObservation) == 1 and _count(db, DeviceObservation) == 2
