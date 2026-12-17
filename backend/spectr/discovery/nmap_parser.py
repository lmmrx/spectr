"""Safe, streaming parser for Nmap XML output.

Uses defusedxml (entity expansion and external entities forbidden). Parsing
stops at the first XML error and returns the hosts read so far, marked
incomplete. Hosts outside the scanned target are dropped.
"""

from __future__ import annotations

import io
import ipaddress
from dataclasses import dataclass, field
from xml.etree.ElementTree import ParseError

from defusedxml import DefusedXmlException
from defusedxml.ElementTree import iterparse

from .sanitize import clean_hostname, clean_ipv4, clean_mac, clean_text

MAX_HOSTS = 70000
MAX_PORTS_PER_HOST = 200


@dataclass
class ServiceResult:
    protocol: str
    port: int
    state: str
    name: str | None


@dataclass
class HostResult:
    ip: str
    state: str
    reason: str | None = None
    mac: str | None = None
    vendor: str | None = None
    hostname: str | None = None
    services: list[ServiceResult] = field(default_factory=list)
    rtt_ms: float | None = None


@dataclass
class ParseResult:
    hosts: list[HostResult] = field(default_factory=list)
    complete: bool = False
    nmap_version: str | None = None
    errors: list[str] = field(default_factory=list)
    dropped: int = 0


def parse_nmap_xml(
    data: bytes, target: ipaddress.IPv4Network | None = None, allowed_ips: set[str] | None = None
) -> ParseResult:
    """Parse Nmap XML. Hosts outside ``target`` or ``allowed_ips`` (when given) are dropped."""
    result = ParseResult()
    if not data:
        result.errors.append("No output from Nmap.")
        return result

    saw_finished = False
    try:
        for event, elem in iterparse(io.BytesIO(data), events=("start", "end"), forbid_dtd=False):
            tag = elem.tag
            if event == "start":
                if tag == "nmaprun":
                    result.nmap_version = clean_text(elem.get("version"), 32)
                continue
            if tag == "host":
                if len(result.hosts) >= MAX_HOSTS:
                    result.errors.append("Host limit reached; remaining output ignored.")
                    break
                host = _parse_host(elem, target)
                if host is not None and allowed_ips is not None and host.ip not in allowed_ips:
                    host = None
                if host is None:
                    result.dropped += 1
                else:
                    result.hosts.append(host)
                elem.clear()
            elif tag == "finished":
                saw_finished = elem.get("exit", "success") == "success"
                if not saw_finished:
                    result.errors.append("Nmap reported an error exit.")
            elif tag == "nmaprun":
                result.complete = saw_finished
    except DefusedXmlException:
        result.errors.append("Output contained forbidden XML constructs and was rejected.")
        result.complete = False
        result.hosts.clear()
        return result
    except ParseError:
        result.errors.append("Output was malformed or truncated; results are partial.")
        result.complete = False

    if not saw_finished and not result.errors:
        result.errors.append("Nmap did not report completion; results are partial.")
    result.complete = result.complete and saw_finished and not result.errors
    return result


def _parse_host(elem, target: ipaddress.IPv4Network | None) -> HostResult | None:
    status = elem.find("status")
    state = clean_text(status.get("state") if status is not None else None, 16) or "unknown"
    reason = clean_text(status.get("reason") if status is not None else None, 64)

    ip = mac = vendor = None
    for addr in elem.findall("address"):
        kind = addr.get("addrtype")
        if kind == "ipv4" and ip is None:
            ip = clean_ipv4(addr.get("addr"))
        elif kind == "mac" and mac is None:
            mac = clean_mac(addr.get("addr"))
            if mac:
                vendor = clean_text(addr.get("vendor"), 128)
    if ip is None:
        return None
    if target is not None and ipaddress.IPv4Address(ip) not in target:
        return None

    hostname = None
    hostnames = elem.find("hostnames")
    if hostnames is not None:
        for hn in hostnames.findall("hostname"):
            hostname = clean_hostname(hn.get("name"))
            if hostname:
                break

    services: list[ServiceResult] = []
    ports = elem.find("ports")
    if ports is not None:
        for p in ports.findall("port")[:MAX_PORTS_PER_HOST]:
            try:
                portid = int(p.get("portid", ""))
            except ValueError:
                continue
            proto = p.get("protocol")
            if proto not in ("tcp", "udp") or not 0 < portid < 65536:
                continue
            st = p.find("state")
            svc = p.find("service")
            services.append(
                ServiceResult(
                    protocol=proto,
                    port=portid,
                    state=clean_text(st.get("state") if st is not None else None, 16) or "unknown",
                    name=clean_text(svc.get("name") if svc is not None else None, 64),
                )
            )

    rtt_ms = None
    times = elem.find("times")
    if times is not None:
        try:
            srtt = int(times.get("srtt", ""))  # microseconds
            if 0 <= srtt < 60_000_000:
                rtt_ms = round(srtt / 1000, 3)
        except ValueError:
            pass

    return HostResult(
        ip=ip, state=state, reason=reason, mac=mac, vendor=vendor, hostname=hostname, services=services, rtt_ms=rtt_ms
    )
