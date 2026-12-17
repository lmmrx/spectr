import time

import pytest

from spectr.db.models import ScopeStatus
from spectr.db.session import make_engine, make_session_factory, run_migrations
from spectr.scope.service import (
    PreviewSigner,
    ScopeError,
    approve_scope,
    normalize_cidr,
    require_authorized,
    revoke_scope,
)


@pytest.fixture
def db(settings):
    settings.data_dir.mkdir(parents=True)
    run_migrations(settings.resolved_database_url)
    engine = make_engine(settings.resolved_database_url)
    with make_session_factory(engine)() as s:
        yield s
    engine.dispose()


@pytest.mark.parametrize(
    "text,expected",
    [
        ("192.168.10.0/24", "192.168.10.0/24"),
        (" 10.20.0.0/24 ", "10.20.0.0/24"),
        ("192.168.10.77/24", "192.168.10.0/24"),  # host bits normalized
        ("172.16.5.9/32", "172.16.5.9/32"),
        ("10.0.0.0/22", "10.0.0.0/22"),
    ],
)
def test_normalize_valid(settings, text, expected):
    assert str(normalize_cidr(text, settings)) == expected


@pytest.mark.parametrize(
    "text,code",
    [
        ("192.168.10.0", "prefix_required"),
        ("192.168.10.0/33", "invalid_cidr"),
        ("300.1.1.0/24", "invalid_cidr"),
        ("fe80::/64", "invalid_cidr"),  # IPv6 not accepted
        ("2001:db8::/120", "invalid_cidr"),
        ("192.168.1.0/24; rm -rf /", "invalid_cidr"),
        ("192.168.1.0/24 -oN /etc/x", "invalid_cidr"),
        ("--script=x/24", "invalid_cidr"),
        ("127.0.0.0/24", "special_range"),
        ("224.0.0.0/24", "special_range"),
        ("169.254.0.0/24", "special_range"),
        ("0.0.0.0/24", "special_range"),
        ("240.0.0.0/24", "special_range"),
        ("8.8.8.0/24", "public_range"),
        ("100.64.0.0/24", "public_range"),
        ("203.0.113.0/24", "public_range"),  # documentation range; ipaddress calls it "private"
        ("198.18.0.0/24", "public_range"),
        ("10.0.0.0/8", "too_large"),
        ("192.168.0.0/16", "too_large"),  # over default 1024 limit
        ("10.0.0.0/21", "too_large"),
    ],
)
def test_normalize_rejects(settings, text, code):
    with pytest.raises(ScopeError) as e:
        normalize_cidr(text, settings)
    assert e.value.code == code


def test_hard_cap_even_if_configured_higher(settings):
    settings.max_scan_addresses = 10**9
    with pytest.raises(ScopeError) as e:
        normalize_cidr("10.0.0.0/15", settings)
    assert e.value.code == "too_large"


def test_non_string_rejected(settings):
    with pytest.raises(ScopeError):
        normalize_cidr(None, settings)  # type: ignore[arg-type]


def test_approve_requires_exact_confirmation(db, settings):
    with pytest.raises(ScopeError) as e:
        approve_scope(db, settings, "192.168.10.77/24", "192.168.10.77/24", "Staff", "op", None)
    assert e.value.code == "confirmation_mismatch"
    scope = approve_scope(db, settings, "192.168.10.77/24", "192.168.10.0/24", "Staff", "op", None)
    assert scope.cidr == "192.168.10.0/24"


def test_unapproved_and_wider_targets_rejected(db, settings):
    approve_scope(db, settings, "192.168.10.0/24", "192.168.10.0/24", "Staff", "op", None)
    db.flush()
    assert require_authorized(db, normalize_cidr("192.168.10.0/25", settings)).cidr == "192.168.10.0/24"
    for wider in ("192.168.10.0/23", "192.168.11.0/24"):
        with pytest.raises(ScopeError) as e:
            require_authorized(db, normalize_cidr(wider, settings))
        assert e.value.code == "not_approved"


def test_revoked_scope_no_longer_authorizes(db, settings):
    scope = approve_scope(db, settings, "192.168.10.0/24", "192.168.10.0/24", "Staff", "op", None)
    db.flush()
    revoke_scope(db, scope.id, "op")
    db.flush()
    assert scope.scope_status == ScopeStatus.REVOKED
    with pytest.raises(ScopeError):
        require_authorized(db, normalize_cidr("192.168.10.0/24", settings))
    with pytest.raises(ScopeError) as e:
        revoke_scope(db, scope.id, "op")
    assert e.value.code == "already_revoked"


def _issue(signer, cidr="192.168.10.0/24"):
    return signer.issue(
        cidr=cidr, scan_type="host_discovery", scope_id=1, interface_name="eth0",
        local_address="192.168.10.5", address_count=256, nmap_args=["-sn", cidr],
    )


def test_preview_token_roundtrip_and_single_use():
    signer = PreviewSigner(60)
    token, claims = _issue(signer)
    assert signer.redeem(token, "192.168.10.0/24") == claims
    with pytest.raises(ScopeError) as e:
        signer.redeem(token, "192.168.10.0/24")
    assert e.value.code == "preview_used"


def test_preview_mismatch_does_not_consume():
    signer = PreviewSigner(60)
    token, _ = _issue(signer)
    with pytest.raises(ScopeError) as e:
        signer.redeem(token, "192.168.10.0/23")
    assert e.value.code == "confirmation_mismatch"
    signer.redeem(token, "192.168.10.0/24")


def test_preview_expired():
    signer = PreviewSigner(-1)
    token, _ = _issue(signer)
    with pytest.raises(ScopeError) as e:
        signer.redeem(token, "192.168.10.0/24")
    assert e.value.code == "preview_expired"


@pytest.mark.parametrize("mutate", ["tamper_body", "other_key", "garbage"])
def test_preview_forgery_rejected(mutate):
    signer = PreviewSigner(60)
    token, _ = _issue(signer)
    if mutate == "tamper_body":
        other, _ = _issue(PreviewSigner(60, key=b"x" * 32), cidr="192.168.0.0/22")
        token = other.split(".")[0] + "." + token.split(".")[1]
    elif mutate == "other_key":
        token, _ = _issue(PreviewSigner(60))
    else:
        token = "not-a-token"
    with pytest.raises(ScopeError) as e:
        signer.redeem(token, "192.168.10.0/24")
    assert e.value.code == "invalid_preview"


def test_used_nonces_are_pruned_after_expiry():
    signer = PreviewSigner(0.05)
    token, _ = _issue(signer)
    signer.redeem(token, "192.168.10.0/24")
    time.sleep(0.1)
    signer._ttl = 60
    later, _ = _issue(signer)
    signer.redeem(later, "192.168.10.0/24")
    assert len(signer._used) == 1
