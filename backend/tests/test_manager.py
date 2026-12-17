import ipaddress

import pytest
from conftest import FakeExecutor, fixture_bytes
from sqlalchemy import select

from spectr.db.models import AuditEvent, Device, ScanJob, ScanStatus
from spectr.db.session import make_engine, make_session_factory, run_migrations
from spectr.discovery.nmap_runner import ExecResult
from spectr.scanning.manager import ScanBusy, ScanManager

NET = ipaddress.ip_network("192.168.10.0/24")


@pytest.fixture
def sf(settings):
    settings.data_dir.mkdir(parents=True)
    run_migrations(settings.resolved_database_url)
    engine = make_engine(settings.resolved_database_url)
    yield make_session_factory(engine)
    engine.dispose()


def _create(s):
    job = ScanJob(target_cidr=str(NET), scan_type="host_discovery", initiated_by="tester", address_count=256)
    s.add(job)
    s.flush()
    return job


def _run(sf, settings, executor) -> ScanJob:
    m = ScanManager(sf, settings, lambda: executor)
    job_id = m.launch(_create, ["-sn", str(NET)], NET)
    assert m.wait(15)
    with sf() as s:
        return s.get(ScanJob, job_id)


def test_completed_scan_records_devices(sf, settings):
    job = _run(sf, settings, FakeExecutor())
    assert job.status == ScanStatus.COMPLETED and job.results_complete
    assert job.hosts_seen == 4 and job.nmap_version == "7.95"
    with sf() as s:
        assert len(s.scalars(select(Device)).all()) == 4
        assert s.scalar(select(AuditEvent).where(AuditEvent.action == "scan.finished")).outcome == "success"


@pytest.mark.parametrize(
    "result,status,hosts",
    [
        (ExecResult(fixture_bytes("discovery_truncated.xml"), "", 0), ScanStatus.FAILED, 1),
        (ExecResult(b"", "boom", 1), ScanStatus.FAILED, 0),
        (ExecResult(fixture_bytes("discovery_truncated.xml"), "", None, timed_out=True), ScanStatus.TIMED_OUT, 1),
        (ExecResult(fixture_bytes("discovery_ok.xml")[:400], "", None, truncated=True), ScanStatus.FAILED, 0),
    ],
)
def test_failure_modes_keep_partial_results(sf, settings, result, status, hosts):
    job = _run(sf, settings, FakeExecutor(result))
    assert job.status == status and job.results_complete is False
    assert job.finished_at is not None and job.message
    assert job.hosts_seen == hosts
    assert ("Partial results saved" in job.message) is (hosts > 0)


def test_cancel(sf, settings):
    ex = FakeExecutor(ExecResult(fixture_bytes("discovery_truncated.xml"), "", None), block=True)
    m = ScanManager(sf, settings, lambda: ex)
    job_id = m.launch(_create, ["-sn"], NET)
    assert ex.started.wait(5)
    assert m.cancel(job_id)
    assert m.wait(10)
    with sf() as s:
        job = s.get(ScanJob, job_id)
    assert job.status == ScanStatus.CANCELLED and not job.results_complete
    assert job.message.startswith("Cancelled by operator") and job.hosts_seen == 1
    assert not m.cancel(job_id)


def test_busy_rejects_second_scan(sf, settings):
    ex = FakeExecutor(block=True)
    m = ScanManager(sf, settings, lambda: ex)
    job_id = m.launch(_create, ["-sn"], NET)
    ex.started.wait(5)
    with pytest.raises(ScanBusy):
        m.launch(_create, ["-sn"], NET)
    m.cancel(job_id)
    m.wait(10)
    with sf() as s:
        assert len(s.scalars(select(ScanJob)).all()) == 1


def test_busy_when_db_shows_active_job(sf, settings):
    with sf() as s:
        _create(s).status = ScanStatus.RUNNING
        s.commit()
    with pytest.raises(ScanBusy):
        ScanManager(sf, settings, FakeExecutor).launch(_create, ["-sn"], NET)


def test_recover_interrupted(sf, settings):
    with sf() as s:
        a, b = _create(s), _create(s)
        a.status, b.status = ScanStatus.RUNNING, ScanStatus.QUEUED
        s.commit()
    assert ScanManager(sf, settings, FakeExecutor).recover_interrupted() == 2
    with sf() as s:
        jobs = s.scalars(select(ScanJob)).all()
        assert {j.status for j in jobs} == {ScanStatus.INTERRUPTED}
        assert not any(j.results_complete for j in jobs)


def test_shutdown_cancels_running_scan(sf, settings):
    ex = FakeExecutor(block=True)
    m = ScanManager(sf, settings, lambda: ex)
    job_id = m.launch(_create, ["-sn"], NET)
    ex.started.wait(5)
    m.shutdown(10)
    with sf() as s:
        job = s.get(ScanJob, job_id)
    assert job.status == ScanStatus.CANCELLED and "shut down" in job.message
    with pytest.raises(ScanBusy):
        m.launch(_create, ["-sn"], NET)


def test_missing_nmap_fails_closed(sf, settings):
    job = _run(sf, settings, None)
    assert job.status == ScanStatus.FAILED and "Nmap was not found" in job.message


def test_executor_exception_is_contained(sf, settings):
    job = _run(sf, settings, FakeExecutor(raise_exc=RuntimeError("secret=hunter2 detail")))
    assert job.status == ScanStatus.FAILED
    assert "hunter2" not in job.message and "error id" in job.message
