from datetime import datetime, timedelta, UTC

import pytest
from conftest import approve, start_scan
from sqlalchemy import select

from spectr.db.models import Device, TopologyEdge
from spectr.db.session import make_engine, make_session_factory, run_migrations
from spectr.topology.service import TopologyError, add_evidence, build_graph

NOW = datetime(2026, 10, 28, 12, 0, tzinfo=UTC)
STALE = timedelta(hours=72)


@pytest.fixture
def db(settings):
    settings.data_dir.mkdir(parents=True)
    run_migrations(settings.resolved_database_url)
    engine = make_engine(settings.resolved_database_url)
    with make_session_factory(engine)() as s:
        for i in (1, 2, 3):
            s.add(Device(identity_key=f"mac:00:00:00:00:00:0{i}", identity_basis="mac", first_seen=NOW, last_seen=NOW))
        s.flush()
        yield s
    engine.dispose()


def _edges(db):
    return {e.id: a for e, a in build_graph(db, STALE, NOW).edges}


def test_no_edges_without_evidence(db):
    g = build_graph(db, STALE, NOW)
    assert len(g.nodes) == 3 and g.edges == []
    # An edge row with no evidence (e.g. inserted by hand) is hidden, not drawn.
    db.add(TopologyEdge(source_device_id=1, target_device_id=2, relationship_type="physical_link", first_observed=NOW, last_observed=NOW))
    db.flush()
    g = build_graph(db, STALE, NOW)
    assert g.edges == [] and g.hidden_edges_without_evidence == 1


def test_lldp_physical_link_is_verified(db):
    e = add_evidence(db, 1, 2, "physical_link", "lldp", NOW - timedelta(hours=1), {"local_port": "Gi1/0/1"})
    a = _edges(db)[e.id]
    assert a.verification_state == "verified" and a.confidence == 0.9 and a.evidence_source == "lldp"


def test_manual_evidence_is_unverified(db):
    e = add_evidence(db, 1, 2, "physical_link", "manual", NOW - timedelta(hours=1))
    assert _edges(db)[e.id].verification_state == "unverified"


def test_inferred_never_verified(db):
    e = add_evidence(db, 1, 2, "inferred", "lldp", NOW - timedelta(hours=1))
    a = _edges(db)[e.id]
    assert a.verification_state == "unverified" and a.confidence <= 0.4


def test_stale_evidence(db):
    e = add_evidence(db, 1, 2, "physical_link", "cdp", NOW - timedelta(days=5))
    a = _edges(db)[e.id]
    assert a.verification_state == "stale" and a.confidence < 0.9


def test_contradicting_evidence(db):
    e = add_evidence(db, 1, 3, "wireless_association", "controller", NOW - timedelta(hours=3))
    add_evidence(db, 1, 3, "wireless_association", "controller", NOW - timedelta(hours=1), supports=False)
    a = _edges(db)[e.id]
    assert a.verification_state == "contradicted" and a.contradicting == 1 and a.supporting == 1


def test_newer_support_after_contradiction_lowers_confidence(db):
    e = add_evidence(db, 1, 2, "physical_link", "lldp", NOW - timedelta(hours=5))
    add_evidence(db, 1, 2, "physical_link", "lldp", NOW - timedelta(hours=4), supports=False)
    add_evidence(db, 1, 2, "physical_link", "lldp", NOW - timedelta(hours=1))
    a = _edges(db)[e.id]
    assert a.verification_state == "verified" and a.confidence < 0.9


@pytest.mark.parametrize(
    "args,code",
    [
        ((1, 1, "physical_link", "lldp"), "self_edge"),
        ((1, 2, "same_subnet", "lldp"), "bad_relationship"),
        ((1, 2, "physical_link", "guess"), "bad_source"),
        ((1, 99, "physical_link", "lldp"), "unknown_device"),
    ],
)
def test_invalid_evidence_rejected(db, args, code):
    with pytest.raises(TopologyError) as e:
        add_evidence(db, *args, NOW)
    assert e.value.code == code


def test_contradiction_cannot_create_edge(db):
    with pytest.raises(TopologyError):
        add_evidence(db, 1, 2, "physical_link", "lldp", NOW, supports=False)


def test_discovery_scan_creates_no_edges(client):
    """Devices found on the same subnet must not be linked."""
    approve(client)
    start_scan(client)
    assert client.app.state.scan_manager.wait(15)
    topo = client.get("/api/topology").json()
    assert len(topo["nodes"]) == 4 and topo["edges"] == []
    assert "not assumed to be connected" in topo["notice"]


def test_topology_api_edge_detail(client):
    approve(client)
    start_scan(client)
    client.app.state.scan_manager.wait(15)
    with client.app.state.session_factory() as s:
        a, b = s.scalars(select(Device.id).limit(2)).all()
        edge = add_evidence(s, a, b, "physical_link", "lldp", datetime.now(UTC), {"port": "Gi1/0/5"})
        s.commit()
        edge_id = edge.id
    topo = client.get("/api/topology").json()
    assert [e["verification_state"] for e in topo["edges"]] == ["verified"]
    detail = client.get(f"/api/topology/edges/{edge_id}").json()
    assert detail["evidence"][0]["details"] == {"port": "Gi1/0/5"}
    assert detail["source_device"]["id"] == a
    assert client.get("/api/topology/edges/999").status_code == 404
    ov = client.get("/api/overview").json()
    assert ov["devices_total"] == 4 and ov["edges_by_state"] == {"verified": 1} and ov["last_scan"]["status"] == "completed"
