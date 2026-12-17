"""Sanitizers for data that comes from the network. All of it is untrusted."""

from __future__ import annotations

import ipaddress
import re
import unicodedata

_MAC_RE = re.compile(r"^[0-9A-F]{2}([:-])[0-9A-F]{2}(\1[0-9A-F]{2}){4}$")


def clean_text(value: str | None, max_len: int) -> str | None:
    """Drop control/format characters, collapse whitespace, cap length."""
    if value is None:
        return None
    out = []
    for ch in str(value):
        cat = unicodedata.category(ch)
        if cat[0] == "C":  # control, format, surrogate, private use, unassigned
            continue
        out.append(" " if cat[0] == "Z" else ch)
    text = re.sub(r"\s+", " ", "".join(out)).strip()
    if not text:
        return None
    return text[:max_len]


_HOSTNAME_OK = re.compile(r"^[A-Za-z0-9_.-]+$")


def clean_hostname(value: str | None) -> str | None:
    """Return a DNS-safe hostname or None. Anything unusual is discarded, not repaired."""
    text = clean_text(value, 253)
    if text is None:
        return None
    text = text.rstrip(".").lower()
    if not text or not _HOSTNAME_OK.match(text):
        return None
    if any(len(label) > 63 or not label for label in text.split(".")):
        return None
    return text


def clean_mac(value: str | None) -> str | None:
    """Normalize to AA:BB:CC:DD:EE:FF. Rejects malformed, all-zero, broadcast and multicast."""
    if not value:
        return None
    text = str(value).strip().upper()
    if not _MAC_RE.match(text):
        return None
    text = text.replace("-", ":")
    first = int(text[:2], 16)
    if text in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF") or first & 0x01:
        return None
    return text


def mac_is_randomized(mac: str) -> bool:
    """Locally administered bit set: typical of phone/laptop privacy MACs."""
    return bool(int(mac[:2], 16) & 0x02)


def clean_ipv4(value: str | None) -> str | None:
    if not value:
        return None
    try:
        addr = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    if not isinstance(addr, ipaddress.IPv4Address):
        return None
    return str(addr)
