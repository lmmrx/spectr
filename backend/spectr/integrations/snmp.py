"""Read-only SNMP polling of LLDP and CDP neighbour tables on a switch.

Only GET/WALK of these tables is performed (no SET exists in this module):
  LLDP-MIB  lldpLocChassisIdSubtype/Id, lldpLocPortId, lldpRemTable
  CISCO-CDP-MIB cdpCacheTable, IF-MIB ifDescr (local port names for CDP)

The switch address must be inside an approved scope, because SNMP sends packets
to a hotel device. SNMPv3 with authentication and privacy (SHA-256 + AES-128) is
the default; v2c is accepted with a warning because its community string travels
in clear text.

The PySNMP transport is optional (``pip install pysnmp==7.1.30``) and has only
been exercised with mocked responses.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from typing import Protocol

from spectr.discovery.sanitize import clean_ipv4, clean_mac, clean_text

from .base import Adapter, AdapterError, CollectResult, FieldSpec, Neighbor

LLDP_LOC_CHASSIS_SUBTYPE = "1.0.8802.1.1.2.1.3.1.0"
LLDP_LOC_CHASSIS_ID = "1.0.8802.1.1.2.1.3.2.0"
LLDP_LOC_PORT_TABLE = "1.0.8802.1.1.2.1.3.7.1"  # column 3 = lldpLocPortId
LLDP_REM = "1.0.8802.1.1.2.1.4.1.1"
CDP_CACHE = "1.3.6.1.4.1.9.9.23.1.2.1.1"
IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
MAX_ROWS = 5000

Value = bytes | str | int


class SnmpClient(Protocol):
    def get(self, oid: str) -> Value | None: ...
    def walk(self, oid: str) -> list[tuple[str, Value]]: ...


def _text(v: Value | None, n: int = 120) -> str | None:
    if v is None:
        return None
    if isinstance(v, bytes):
        v = v.decode("utf-8", "replace")
    return clean_text(str(v), n)


def _mac_bytes(v: Value | None) -> str | None:
    if isinstance(v, bytes) and len(v) == 6:
        return clean_mac(":".join(f"{b:02X}" for b in v))
    if isinstance(v, str):
        return clean_mac(v.replace(" ", ":"))
    return None


def _ip_bytes(v: Value | None) -> str | None:
    if isinstance(v, bytes) and len(v) == 4:
        return str(ipaddress.IPv4Address(v))
    return clean_ipv4(_text(v, 45)) if v is not None else None


def _table(rows: Iterable[tuple[str, Value]], base: str) -> dict[str, dict[int, Value]]:
    """{row-index: {column: value}} for a walked table."""
    out: dict[str, dict[int, Value]] = {}
    prefix = base + "."
    for i, (oid, val) in enumerate(rows):
        if i >= MAX_ROWS or not oid.startswith(prefix):
            continue
        col, _, index = oid[len(prefix):].partition(".")
        if col.isdigit() and index:
            out.setdefault(index, {})[int(col)] = val
    return out


def parse_neighbors(client: SnmpClient) -> tuple[list[Neighbor], list[str]]:
    warnings: list[str] = []
    local_mac = None
    if client.get(LLDP_LOC_CHASSIS_SUBTYPE) == 4:  # macAddress
        local_mac = _mac_bytes(client.get(LLDP_LOC_CHASSIS_ID))
    if not local_mac:
        warnings.append("The switch did not report a MAC chassis ID, so its neighbours cannot be linked to it.")

    local_ports = {idx: _text(row.get(3), 64) for idx, row in _table(client.walk(LLDP_LOC_PORT_TABLE), LLDP_LOC_PORT_TABLE).items()}
    out: list[Neighbor] = []
    for index, row in _table(client.walk(LLDP_REM), LLDP_REM).items():
        parts = index.split(".")
        local_port = local_ports.get(parts[1]) if len(parts) >= 2 else None
        remote_mac = _mac_bytes(row.get(5)) if row.get(4) == 4 else None
        out.append(Neighbor("lldp", local_mac, local_port, remote_mac, _text(row.get(9)), None, _text(row.get(7), 64) or _text(row.get(8), 64)))

    ifdescr = {idx: _text(v, 64) for idx, v in ((o.rsplit(".", 1)[1], v) for o, v in client.walk(IF_DESCR) if o.startswith(IF_DESCR + "."))}
    for index, row in _table(client.walk(CDP_CACHE), CDP_CACHE).items():
        if_index = index.split(".")[0]
        device_id = _text(row.get(6))
        out.append(Neighbor("cdp", local_mac, ifdescr.get(if_index), None, device_id, _ip_bytes(row.get(4)), _text(row.get(7), 64)))
    return out, warnings


class PySnmpClient:  # pragma: no cover - needs a real SNMP agent
    """Synchronous wrapper around PySNMP 7 asyncio hlapi. GET and WALK only."""

    def __init__(self, host: str, version: str, secrets: dict[str, str], timeout: float = 2.0, retries: int = 1):
        try:
            from pysnmp.hlapi.v3arch import asyncio as hl
        except ImportError as e:
            raise AdapterError("pysnmp_missing", "PySNMP is not installed. Run: pip install pysnmp==7.1.30") from e
        self._hl = hl
        self._host, self._timeout, self._retries = host, timeout, retries
        if version == "v2c":
            self._auth = hl.CommunityData(secrets["community"], mpModel=1)
        else:
            self._auth = hl.UsmUserData(
                secrets["username"], authKey=secrets["auth_key"], privKey=secrets["priv_key"],
                authProtocol=hl.usmHMAC192SHA256AuthProtocol, privProtocol=hl.usmAesCfb128Protocol,
            )

    def _run(self, coro):
        import asyncio

        return asyncio.run(coro)

    async def _target(self):
        return await self._hl.UdpTransportTarget.create((self._host, 161), timeout=self._timeout, retries=self._retries)

    def get(self, oid: str):
        hl = self._hl

        async def go():
            err, status, _, binds = await hl.get_cmd(hl.SnmpEngine(), self._auth, await self._target(), hl.ContextData(),
                                                     hl.ObjectType(hl.ObjectIdentity(oid)))
            if err or status:
                return None
            return _plain(binds[0][1])

        return self._run(go())

    def walk(self, oid: str):
        hl = self._hl

        async def go():
            rows = []
            async for err, status, _, binds in hl.walk_cmd(hl.SnmpEngine(), self._auth, await self._target(), hl.ContextData(),
                                                            hl.ObjectType(hl.ObjectIdentity(oid)), lexicographicMode=False):
                if err:
                    raise AdapterError("snmp_failed", f"SNMP error: {err}")
                if status:
                    break
                for name, val in binds:
                    rows.append((str(name), _plain(val)))
                    if len(rows) >= MAX_ROWS:
                        return rows
            return rows

        return self._run(go())


def _plain(val):  # pragma: no cover - PySNMP types
    try:
        return int(val)
    except (TypeError, ValueError):
        pass
    try:
        return bytes(val.asOctets())
    except AttributeError:
        return str(val)


class SnmpAdapter(Adapter):
    kind = "snmp_lldp_cdp"
    title = "SNMP LLDP/CDP neighbours (switch)"
    description = "Reads LLDP and CDP neighbour tables from one switch over read-only SNMP to verify physical links."
    api_versions = ("SNMPv3 (SHA-256/AES-128)", "SNMPv2c (not recommended)")
    default_endpoint = None
    probes_hotel_network = True
    credential_fields = (
        FieldSpec("username", "SNMPv3 user", "secret", False),
        FieldSpec("auth_key", "SNMPv3 auth key (SHA-256)", "secret", False),
        FieldSpec("priv_key", "SNMPv3 privacy key (AES-128)", "secret", False),
        FieldSpec("community", "v2c community (only for v2c)", "secret", False),
    )
    option_fields = ()
    limitations = (
        "The switch IP must be inside an approved scope.",
        "Configure a read-only SNMP view on the switch limited to LLDP-MIB, CISCO-CDP-MIB and IF-MIB.",
        "Tested with mocked SNMP responses only.",
    )

    def __init__(self, *a, client_factory=None, **kw):
        super().__init__(*a, **kw)
        self._client_factory = client_factory

    @property
    def host(self) -> str:
        ip = clean_ipv4(self.endpoint)
        if not ip:
            raise AdapterError("bad_endpoint", "Enter the switch's IPv4 address.")
        return ip

    def version(self, api_version: str) -> str:
        return "v2c" if api_version.startswith("SNMPv2c") else "v3"

    def _client(self) -> SnmpClient:
        version = self.version(self.options.get("_api_version", ""))
        need = ("community",) if version == "v2c" else ("username", "auth_key", "priv_key")
        if any(not self.secrets.get(k) for k in need):
            raise AdapterError("no_credentials", f"Missing SNMP credentials: {', '.join(need)}.")
        if version == "v3" and (len(self.secrets["auth_key"]) < 8 or len(self.secrets["priv_key"]) < 8):
            raise AdapterError("weak_credentials", "SNMPv3 keys must be at least 8 characters.")
        factory = self._client_factory or PySnmpClient
        return factory(self.host, version, self.secrets)

    def test(self) -> str:
        c = self._client()
        if c.get("1.3.6.1.2.1.1.5.0") is None:  # sysName.0
            raise AdapterError("no_response", "The switch did not answer. Check the address, credentials and SNMP view.")
        return f"The switch at {self.host} answered SNMP ({_text(c.get('1.3.6.1.2.1.1.5.0'))})."

    def collect(self) -> CollectResult:
        neighbors, warnings = parse_neighbors(self._client())
        return CollectResult(neighbors=neighbors, warnings=warnings, complete=not warnings)
