"""Cisco Catalyst 9800 wireless controller via RESTCONF (IOS-XE 17.x), read-only.

Paths used (all GET, YANG operational models):
  Cisco-IOS-XE-wireless-access-point-oper:access-point-oper-data/capwap-data
  Cisco-IOS-XE-wireless-client-oper:client-oper-data/common-oper-data      (optional)
  Cisco-IOS-XE-wireless-client-oper:client-oper-data/dot11-oper-data       (optional)
  Cisco-IOS-XE-wireless-client-oper:client-oper-data/sisf-db-mac           (optional)

IMPORTANT: YANG field names differ between IOS-XE releases. These mappings were
written against published models and tested only with mocked responses. Verify
them on the hotel's controller before relying on the data. RESTCONF access must
be restricted to read operations on the controller (AAA/NACM); SPECTR never
sends anything except GET.
"""

from __future__ import annotations

import base64

from spectr.discovery.sanitize import clean_ipv4, clean_mac, clean_text

from .base import Adapter, AdapterError, ClientSeen, CollectResult, FieldSpec, InfraDevice
from .http import HttpError, ReadOnlyHttpClient

AP_PATH = "/restconf/data/Cisco-IOS-XE-wireless-access-point-oper:access-point-oper-data/capwap-data"
CLIENT_BASE = "/restconf/data/Cisco-IOS-XE-wireless-client-oper:client-oper-data"


def _rows(data: object) -> list[dict]:
    """RESTCONF wraps lists as {"module:container": [...]}; unwrap defensively."""
    if isinstance(data, dict) and len(data) == 1:
        data = next(iter(data.values()))
    return [r for r in data if isinstance(r, dict)] if isinstance(data, list) else []


def _dig(obj: object, *keys: str):
    for k in keys:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(k)
    return obj


class CatalystAdapter(Adapter):
    kind = "catalyst9800"
    title = "Cisco Catalyst 9800 WLC (RESTCONF)"
    description = "Reads access points and, optionally, client-to-AP associations from a Catalyst 9800 controller."
    api_versions = ("IOS-XE 17.x RESTCONF",)
    default_endpoint = None
    credential_fields = (
        FieldSpec("username", "Username (read-only)", "secret", True),
        FieldSpec("password", "Password", "secret", True),
    )
    option_fields = (
        FieldSpec("include_clients", "Import clients and their AP association", "bool", False,
                  "Off by default. Includes guest devices; enable only if you need floor estimates.", default=False),
    )
    limitations = (
        "YANG field mappings are untested against a real controller; verify on your IOS-XE release.",
        "The controller certificate must verify. Add its CA file if it uses a private certificate.",
        "AP neighbour (CDP/LLDP) data is not read from the WLC; use the SNMP integration on switches.",
    )

    def _client(self) -> ReadOnlyHttpClient:
        user, pw = self.secrets.get("username"), self.secrets.get("password")
        if not user or not pw:
            raise AdapterError("no_credentials", "Username and password are required.")
        token = base64.b64encode(f"{user}:{pw}".encode()).decode()
        return ReadOnlyHttpClient(
            self.endpoint, {"Authorization": f"Basic {token}", "Accept": "application/yang-data+json"},
            ca_file=self.ca_file, rate_per_second=2, transport=self.transport,
        )

    def test(self) -> str:
        data, _ = self._client().get(AP_PATH)
        return f"Connected to the controller; it reports {len(_rows(data))} access point(s)."

    def collect(self) -> CollectResult:
        client = self._client()
        res = CollectResult()
        names: dict[str, str] = {}
        for ap in _rows(client.get(AP_PATH)[0]):
            name = clean_text(ap.get("name"), 120)
            mac = clean_mac(_dig(ap, "device-detail", "static-info", "board-data", "wtp-enet-mac")) or clean_mac(ap.get("wtp-mac"))
            res.infrastructure.append(InfraDevice(
                mac=mac, ip=clean_ipv4(ap.get("ip-addr")), name=name,
                model=clean_text(_dig(ap, "device-detail", "static-info", "ap-models", "model"), 60),
                role="access_point", ref=name,
            ))
            if name and mac:
                names[name] = mac

        if self.options.get("include_clients"):
            try:
                common = _rows(client.get(f"{CLIENT_BASE}/common-oper-data")[0])
                dot11 = {clean_mac(r.get("ms-mac-address")): r for r in _rows(client.get(f"{CLIENT_BASE}/dot11-oper-data")[0])}
                sisf = {clean_mac(r.get("mac-addr")): r for r in _rows(client.get(f"{CLIENT_BASE}/sisf-db-mac")[0])}
            except HttpError as e:
                res.warnings.append(f"Client data: {e.message}")
                res.complete = False
                return res
            for c in common:
                mac = clean_mac(c.get("client-mac"))
                if not mac:
                    continue
                ap_name = clean_text(c.get("ap-name"), 120)
                ip = clean_ipv4(_dig(sisf.get(mac), "ipv4-binding", "ip-key", "ip-addr"))
                res.clients.append(ClientSeen(
                    mac=mac, ip=ip, hostname=None, ap_ref=ap_name,
                    ssid=clean_text(_dig(dot11.get(mac), "vap-ssid"), 64),
                    connected=str(c.get("co-state", "")) == "client-status-run",
                ))
        return res
