"""Local interface detection. Read-only; sends nothing on the network."""

from __future__ import annotations

import ipaddress
import re
import shutil
import socket
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

import psutil

from spectr.scope.service import is_rfc1918


@dataclass
class InterfaceInfo:
    name: str
    is_up: bool
    address: str
    netmask: str
    network: str  # attached IPv4 network, e.g. 192.168.1.0/24
    address_count: int
    mac: str | None = None
    proposed_target: str | None = None
    proposal_notes: list[str] = field(default_factory=list)


def detect_interfaces(max_scan_addresses: int) -> list[InterfaceInfo]:
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    link_family = getattr(psutil, "AF_LINK", None)
    results: list[InterfaceInfo] = []

    for name, entries in addrs.items():
        st = stats.get(name)
        is_up = bool(st and st.isup)
        mac = next((e.address for e in entries if link_family is not None and e.family == link_family), None)
        for e in entries:
            if e.family != socket.AF_INET or not e.netmask:
                continue
            try:
                iface = ipaddress.IPv4Interface(f"{e.address}/{e.netmask}")
            except ValueError:
                continue
            ip = iface.ip
            if ip.is_loopback or ip.is_link_local or ip.is_unspecified:
                continue
            net = iface.network
            info = InterfaceInfo(
                name=name,
                is_up=is_up,
                address=str(ip),
                netmask=e.netmask,
                network=str(net),
                address_count=net.num_addresses,
                mac=mac,
            )
            _propose(info, net, max_scan_addresses)
            results.append(info)
    results.sort(key=lambda i: (not i.is_up, i.name))
    return results


# ---------------------------------------------------------------- default gateway (read-only, local)

_WIN_ROUTE = re.compile(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d{1,3}(?:\.\d{1,3}){3})\s+", re.M)
_MAC_ROUTE = re.compile(r"gateway:\s*(\d{1,3}(?:\.\d{1,3}){3})")


def parse_windows_route(text: str) -> set[str]:
    return {g for g in _WIN_ROUTE.findall(text) if _valid_gw(g)}


def parse_linux_route(text: str) -> set[str]:
    out = set()
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 3 and parts[1] == "00000000":
            try:
                gw = str(ipaddress.IPv4Address(bytes.fromhex(parts[2])[::-1]))
            except ValueError:
                continue
            if _valid_gw(gw):
                out.add(gw)
    return out


def parse_mac_route(text: str) -> set[str]:
    return {g for g in _MAC_ROUTE.findall(text) if _valid_gw(g)}


def _valid_gw(ip: str) -> bool:
    try:
        a = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return not (a.is_unspecified or a.is_loopback or a.is_multicast)


def default_gateways() -> set[str]:
    """This computer's IPv4 default gateway(s), from the local routing table. Sends nothing."""
    try:
        if sys.platform.startswith("linux"):
            return parse_linux_route(Path("/proc/net/route").read_text())
        exe = shutil.which("route")
        if not exe:
            return set()
        if sys.platform == "win32":
            args, parse = [exe, "print", "-4", "0.0.0.0"], parse_windows_route
            kw = {"creationflags": subprocess.CREATE_NO_WINDOW}
        else:
            args, parse, kw = [exe, "-n", "get", "default"], parse_mac_route, {}
        res = subprocess.run(args, capture_output=True, timeout=5, shell=False, stdin=subprocess.DEVNULL, check=False, **kw)
        return parse(res.stdout[:65536].decode("utf-8", "replace"))
    except Exception:  # never let gateway detection break a scan
        return set()


def _propose(info: InterfaceInfo, net: ipaddress.IPv4Network, max_addresses: int) -> None:
    """Suggest a target. A proposal is never an approval."""
    if not info.is_up:
        info.proposal_notes.append("Interface is down.")
        return
    if not is_rfc1918(net):
        info.proposal_notes.append("Attached network is not a private range; no proposal made.")
        return
    if net.num_addresses > max_addresses:
        # Suggest the /24 around our own address rather than the whole network.
        narrowed = ipaddress.IPv4Interface(f"{info.address}/24").network
        info.proposed_target = str(narrowed)
        info.proposal_notes.append(
            f"Attached network {net} exceeds the scan size limit; proposing {narrowed} around this host."
        )
    else:
        info.proposed_target = str(net)
    info.proposal_notes.append("Confirm you are authorized to scan this range before approving it.")
