"""Scan authorization: what may be scanned, and proof the operator confirmed it.

Rules:
* Targets are IPv4 CIDRs, normalized by :mod:`ipaddress`.
* Loopback, multicast, link-local, reserved, unspecified and broadcast ranges
  are always rejected. Public ranges are rejected unless explicitly allowed.
* A target may not exceed the configured size limit.
* A target must lie entirely inside an *approved* scope. Scopes are never
  widened automatically.
* Starting a scan needs a signed, one-time, short-lived preview token plus the
  operator re-typing the exact target.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import threading
import time
from dataclasses import asdict, dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from spectr.config import HARD_MAX_SCAN_ADDRESSES, Settings
from spectr.db.base import utcnow
from spectr.db.models import ScopeStatus, Subnet

_CIDR_CHARS = re.compile(r"^[0-9./]{7,18}$")
MIN_PREFIX = 16  # never anything larger than a /16

# Explicit RFC 1918 list. ipaddress.is_private is broader (it includes
# documentation and benchmarking ranges), so it is not used for this decision.
RFC1918 = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def is_rfc1918(net: ipaddress.IPv4Network) -> bool:
    return any(net.subnet_of(p) for p in RFC1918)


class ScopeError(ValueError):
    """Raised when a range is invalid or not authorized. ``code`` is stable for clients."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def normalize_cidr(text: str, settings: Settings) -> ipaddress.IPv4Network:
    """Validate a CIDR string and return the normalized network."""
    if not isinstance(text, str):
        raise ScopeError("invalid_cidr", "CIDR must be a string.")
    candidate = text.strip()
    if "/" not in candidate:
        raise ScopeError("prefix_required", "Include a prefix length, for example 192.168.10.0/24.")
    if not _CIDR_CHARS.match(candidate):
        raise ScopeError("invalid_cidr", "Only IPv4 CIDR notation is accepted (e.g. 10.0.0.0/24).")
    try:
        net = ipaddress.ip_network(candidate, strict=False)
    except ValueError:
        raise ScopeError("invalid_cidr", "Not a valid IPv4 network.") from None
    if not isinstance(net, ipaddress.IPv4Network):  # pragma: no cover - regex already blocks IPv6
        raise ScopeError("ipv6_unsupported", "IPv6 scanning is not supported in this version.")

    addr = net.network_address
    if addr.is_unspecified or net.prefixlen == 0:
        raise ScopeError("special_range", "The unspecified range cannot be scanned.")
    if addr.is_loopback:
        raise ScopeError("special_range", "Loopback ranges cannot be scanned.")
    if addr.is_multicast:
        raise ScopeError("special_range", "Multicast ranges cannot be scanned.")
    if addr.is_link_local:
        raise ScopeError("special_range", "Link-local ranges cannot be scanned.")
    if addr.is_reserved or net.broadcast_address == ipaddress.IPv4Address("255.255.255.255"):
        raise ScopeError("special_range", "Reserved ranges cannot be scanned.")
    if not is_rfc1918(net) and not settings.allow_public_targets:
        raise ScopeError(
            "public_range",
            "Only private (RFC 1918) ranges may be scanned. Public targets are disabled by configuration.",
        )
    if net.prefixlen < MIN_PREFIX or net.num_addresses > HARD_MAX_SCAN_ADDRESSES:
        raise ScopeError("too_large", f"Ranges larger than /{MIN_PREFIX} are never allowed.")
    if net.num_addresses > settings.max_scan_addresses:
        raise ScopeError(
            "too_large",
            f"{net} has {net.num_addresses} addresses; the configured limit is "
            f"{settings.max_scan_addresses}. Use a smaller range.",
        )
    return net


def approved_scopes(session: Session) -> list[Subnet]:
    return list(session.scalars(select(Subnet).where(Subnet.scope_status == ScopeStatus.APPROVED)))


def find_covering_scope(session: Session, target: ipaddress.IPv4Network) -> Subnet | None:
    """Return the smallest approved scope that fully contains ``target``."""
    best: tuple[int, Subnet] | None = None
    for scope in approved_scopes(session):
        scope_net = ipaddress.ip_network(scope.cidr)
        if (isinstance(scope_net, ipaddress.IPv4Network) and target.subnet_of(scope_net)
                and (best is None or scope_net.prefixlen > best[0])):
            best = (scope_net.prefixlen, scope)
    return best[1] if best else None


def require_authorized(session: Session, target: ipaddress.IPv4Network) -> Subnet:
    scope = find_covering_scope(session, target)
    if scope is None:
        raise ScopeError(
            "not_approved",
            f"{target} is not inside any approved scope. Approve the range first; "
            "reachability alone does not mean a network may be scanned.",
        )
    return scope


def approve_scope(
    session: Session, settings: Settings, cidr: str, confirm_cidr: str, label: str, actor: str, notes: str | None
) -> Subnet:
    net = normalize_cidr(cidr, settings)
    if confirm_cidr.strip() != str(net):
        raise ScopeError(
            "confirmation_mismatch",
            f"Confirmation must be the exact normalized range '{net}'.",
        )
    existing = session.scalar(select(Subnet).where(Subnet.cidr == str(net)))
    if existing is not None:
        if existing.scope_status == ScopeStatus.APPROVED:
            raise ScopeError("already_approved", f"{net} is already approved.")
        existing.scope_status = ScopeStatus.APPROVED
        existing.label = label
        existing.notes = notes
        existing.approved_by = actor
        existing.approved_at = utcnow()
        existing.revoked_by = None
        existing.revoked_at = None
        return existing
    scope = Subnet(cidr=str(net), label=label, notes=notes, approved_by=actor, scope_status=ScopeStatus.APPROVED)
    session.add(scope)
    return scope


def revoke_scope(session: Session, scope_id: int, actor: str) -> Subnet:
    scope = session.get(Subnet, scope_id)
    if scope is None:
        raise ScopeError("not_found", "Scope not found.")
    if scope.scope_status == ScopeStatus.REVOKED:
        raise ScopeError("already_revoked", "Scope is already revoked.")
    scope.scope_status = ScopeStatus.REVOKED
    scope.revoked_by = actor
    scope.revoked_at = utcnow()
    return scope


# --------------------------------------------------------------------------- preview tokens


@dataclass(frozen=True)
class PreviewClaims:
    cidr: str
    scan_type: str
    scope_id: int
    interface_name: str | None
    local_address: str | None
    address_count: int
    nmap_args: list[str]
    exp: float
    nonce: str


class PreviewSigner:
    """HMAC-signed, expiring, single-use tokens binding the exact previewed scan.

    The key lives only in memory, so tokens do not survive a restart.
    """

    def __init__(self, ttl_seconds: int, key: bytes | None = None):
        self._key = key or secrets.token_bytes(32)
        self._ttl = ttl_seconds
        self._used: dict[str, float] = {}
        self._lock = threading.Lock()

    def issue(self, **fields) -> tuple[str, PreviewClaims]:
        claims = PreviewClaims(exp=time.time() + self._ttl, nonce=secrets.token_urlsafe(16), **fields)
        body = json.dumps(asdict(claims), sort_keys=True, separators=(",", ":")).encode()
        sig = hmac.new(self._key, body, hashlib.sha256).digest()
        token = _b64(body) + "." + _b64(sig)
        return token, claims

    def redeem(self, token: str, confirmed_target: str) -> PreviewClaims:
        """Verify the token and the operator's typed target, then consume the token.

        A confirmation mismatch does not consume the token, so a typo can be retried.
        """
        try:
            body_b64, sig_b64 = token.split(".", 1)
            body = _unb64(body_b64)
            sig = _unb64(sig_b64)
        except (ValueError, TypeError):
            raise ScopeError("invalid_preview", "Preview token is malformed.") from None
        expected = hmac.new(self._key, body, hashlib.sha256).digest()
        if not hmac.compare_digest(sig, expected):
            raise ScopeError("invalid_preview", "Preview token is not valid.")
        try:
            claims = PreviewClaims(**json.loads(body))
        except (ValueError, TypeError):
            raise ScopeError("invalid_preview", "Preview token is malformed.") from None
        now = time.time()
        if claims.exp < now:
            raise ScopeError("preview_expired", "Preview expired. Review the target again before scanning.")
        if confirmed_target.strip() != claims.cidr:
            raise ScopeError(
                "confirmation_mismatch", f"Type the exact target '{claims.cidr}' to confirm this scan."
            )
        with self._lock:
            self._used = {n: e for n, e in self._used.items() if e >= now}
            if claims.nonce in self._used:
                raise ScopeError("preview_used", "This preview was already used. Create a new preview.")
            self._used[claims.nonce] = claims.exp
        return claims


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)
