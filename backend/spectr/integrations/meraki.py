"""Cisco Meraki Dashboard API v1, read-only.

Endpoints used (all GET):
  /organizations/{orgId}                      connection test
  /organizations/{orgId}/devices              infrastructure inventory
  /devices/{serial}/lldpCdp                   LLDP/CDP neighbours per device
  /networks/{networkId}/clients               clients and their current AP (optional)

Use a dedicated Dashboard administrator with **read-only** organization access
and an API key created for SPECTR alone.
"""

from __future__ import annotations

import re

from spectr.discovery.sanitize import clean_hostname, clean_ipv4, clean_mac, clean_text

from .base import Adapter, AdapterError, ClientSeen, CollectResult, FieldSpec, InfraDevice, Neighbor
from .http import HttpError, ReadOnlyHttpClient

MERAKI_HOSTS = {"api.meraki.com", "api.meraki.ca", "api.meraki.cn", "api.meraki.in", "api.gov-meraki.com", ".meraki.com"}
ROLE = {"wireless": "access_point", "switch": "switch", "appliance": "router", "cellularGateway": "router"}
MAX_NEIGHBOR_LOOKUPS = 200
_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SERIAL = re.compile(r"^[A-Z0-9-]{4,32}$")


def _hexmac(value: str | None) -> str | None:
    """Accept MACs with or without separators (CDP device IDs are often bare hex)."""
    if not value:
        return None
    raw = re.sub(r"[^0-9A-Fa-f]", "", str(value))
    if len(raw) != 12:
        return None
    return clean_mac(":".join(raw[i : i + 2] for i in range(0, 12, 2)))


class MerakiAdapter(Adapter):
    kind = "meraki"
    title = "Cisco Meraki Dashboard"
    description = "Reads devices, LLDP/CDP neighbours and (optionally) client-to-AP associations from the Meraki cloud API."
    api_versions = ("v1",)
    default_endpoint = "https://api.meraki.com/api/v1"
    credential_fields = (FieldSpec("api_key", "API key (read-only admin)", "secret", True, "Create a dedicated read-only Dashboard admin for SPECTR."),)
    option_fields = (
        FieldSpec("organization_id", "Organization ID", "text", True),
        FieldSpec("network_ids", "Network IDs (optional, comma-separated)", "list", False, "Limit client lookups to these networks."),
        FieldSpec("include_clients", "Import clients and their AP association", "bool", False,
                  "Off by default. Includes guest devices; enable only if you need floor estimates.", default=False),
        FieldSpec("client_timespan_seconds", "Client lookback (seconds)", "number", False, "300–86400", default=3600),
    )
    limitations = (
        "Requires outbound HTTPS from this computer to the Meraki cloud.",
        "Only devices whose IP falls inside an approved scope are imported.",
        "Client data is only as current as the Dashboard's own reporting.",
    )

    def _client(self) -> ReadOnlyHttpClient:
        key = self.secrets.get("api_key")
        if not key:
            raise AdapterError("no_credentials", "No API key is stored.")
        return ReadOnlyHttpClient(
            self.endpoint, {"Authorization": f"Bearer {key}"}, allowed_hosts=MERAKI_HOSTS,
            ca_file=self.ca_file, rate_per_second=5, transport=self.transport,
        )

    def _org(self) -> str:
        org = str(self.options.get("organization_id") or "")
        if not _ID.match(org):
            raise AdapterError("bad_option", "Organization ID is missing or invalid.")
        return org

    def test(self) -> str:
        data, _ = self._client().get(f"/organizations/{self._org()}")
        name = clean_text(data.get("name") if isinstance(data, dict) else None, 120) or "unnamed"
        return f"Connected to Meraki organization “{name}”."

    def collect(self) -> CollectResult:
        client, org = self._client(), self._org()
        res = CollectResult()
        devices = client.get_paged(f"/organizations/{org}/devices", {"perPage": 1000})
        networks: set[str] = set()
        serials: list[str] = []
        for d in devices:
            if not isinstance(d, dict):
                continue
            serial = str(d.get("serial") or "")
            res.infrastructure.append(
                InfraDevice(
                    mac=clean_mac(d.get("mac")), ip=clean_ipv4(d.get("lanIp")),
                    name=clean_text(d.get("name"), 120), model=clean_text(d.get("model"), 60),
                    role=ROLE.get(str(d.get("productType")), "other"),
                    ref=serial if _SERIAL.match(serial) else None,
                )
            )
            if d.get("networkId") and _ID.match(str(d["networkId"])):
                networks.add(str(d["networkId"]))
            if _SERIAL.match(serial) and d.get("productType") in ("switch", "wireless"):
                serials.append(serial)

        for serial in serials[:MAX_NEIGHBOR_LOOKUPS]:
            try:
                data, _ = client.get(f"/devices/{serial}/lldpCdp")
            except HttpError as e:
                res.warnings.append(f"LLDP/CDP for {serial}: {e.message}")
                res.complete = False
                continue
            res.neighbors.extend(_parse_lldp_cdp(data))
        if len(serials) > MAX_NEIGHBOR_LOOKUPS:
            res.warnings.append(f"Neighbour lookups limited to {MAX_NEIGHBOR_LOOKUPS} devices.")
            res.complete = False

        if self.options.get("include_clients"):
            wanted = [n for n in (self.options.get("network_ids") or []) if _ID.match(str(n))] or sorted(networks)
            span = max(300, min(int(self.options.get("client_timespan_seconds") or 3600), 86400))
            for net in wanted:
                try:
                    clients = client.get_paged(f"/networks/{net}/clients", {"timespan": span, "perPage": 1000})
                except HttpError as e:
                    res.warnings.append(f"Clients for network {net}: {e.message}")
                    res.complete = False
                    continue
                for c in clients:
                    mac = clean_mac(c.get("mac")) if isinstance(c, dict) else None
                    if not mac:
                        continue
                    res.clients.append(
                        ClientSeen(
                            mac=mac, ip=clean_ipv4(c.get("ip")), hostname=clean_hostname(c.get("description")),
                            ap_ref=str(c.get("recentDeviceSerial") or "") or clean_mac(c.get("recentDeviceMac")),
                            ssid=clean_text(c.get("ssid"), 64), connected=str(c.get("status", "")).lower() == "online",
                        )
                    )
        return res


def _parse_lldp_cdp(data: object) -> list[Neighbor]:
    out: list[Neighbor] = []
    if not isinstance(data, dict):
        return out
    local_mac = clean_mac(data.get("sourceMac"))
    ports = data.get("ports") if isinstance(data.get("ports"), dict) else {}
    for port_name, info in ports.items():
        if not isinstance(info, dict):
            continue
        lldp, cdp = info.get("lldp"), info.get("cdp")
        if isinstance(lldp, dict):
            out.append(Neighbor(
                "lldp", local_mac, clean_text(lldp.get("sourcePort") or port_name, 64),
                _hexmac(lldp.get("chassisId")), clean_text(lldp.get("systemName"), 120),
                clean_ipv4(lldp.get("managementAddress")), clean_text(lldp.get("portId"), 64),
            ))
        if isinstance(cdp, dict):
            out.append(Neighbor(
                "cdp", local_mac, clean_text(cdp.get("sourcePort") or port_name, 64),
                _hexmac(cdp.get("deviceId")), clean_text(cdp.get("deviceId"), 120),
                clean_ipv4(cdp.get("address")), clean_text(cdp.get("portId"), 64),
            ))
    return out
