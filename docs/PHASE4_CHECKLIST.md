# Phase 4 Checklist and Review

Goal: optional Cisco integrations, built and tested with mocked responses first.

## Implemented
- [x] **Adapter interface** (`integrations/base.py`). Adapters only `test()` and `collect()`; they return plain data, and `service.apply_result` decides what enters the inventory.
- [x] **Read-only HTTPS client** (`integrations/http.py`):
  - GET only (a test asserts it has no other public methods)
  - https only, TLS always verified (an optional private CA file; no way to disable verification)
  - no credentials in URLs; redirects followed manually and only to allowed hosts, so `Authorization` never reaches another host
  - timeouts, a client-side rate limit, bounded retries on HTTP 429, a 5 MB response cap, JSON only, and blocking of `..` in paths
- [x] **Cisco Meraki Dashboard API v1.** Organization devices, per-device `lldpCdp`, and network clients (optional, off by default because it includes guests). Endpoint restricted to documented Meraki API hosts and `/api/v1`. Bearer API key.
- [x] **Cisco Catalyst 9800 RESTCONF (IOS-XE 17.x).** AP list and optional client, SSID and IP data from the wireless operational YANG models. Basic auth, `application/yang-data+json`. Private address or host name only.
- [x] **SNMP LLDP/CDP** (switch). Read-only GET/WALK of LLDP-MIB, CISCO-CDP-MIB and IF-MIB. SNMPv3 (SHA-256/AES-128) by default; v2c allowed with a warning. Keys must be at least 8 characters. The switch IP must be inside an approved scope at test and collect time. PySNMP is optional (`requirements-optional.txt`).
- [x] **Enable rules (fail closed).** Product, API version, endpoint, required options, stored credentials, a passing connection test and a read-only confirmation are all required. Changing the endpoint, version, CA file or credentials disables the integration again. A failed test disables it.
- [x] **Credentials.** Kept in `<data_dir>/secrets/integrations.json`, separate from `spectr.db` and the repository. Encrypted with Windows DPAPI (current user) on Windows; 0600/0700 permissions elsewhere. Write-only through the API: only "set / when / which fields" is shown. Rotation and removal are supported. Values never appear in responses, the audit log or logs (tested with debug-level log capture).
- [x] **Manual collection only.** There is no schedule. Collection runs through the shared activity gate, so it never overlaps scans or monitoring.
- [x] **Applying results conservatively:**
  - only devices whose IP is inside an approved scope are imported; others are counted as skipped
  - infrastructure is matched by MAC; devices without a MAC are skipped
  - controller client-to-AP associations become `wireless_association` edges (source `controller`, verified)
  - when a client is reported on a different AP, the old association gets contradicting evidence
  - LLDP/CDP neighbours become `physical_link` edges, but only when both ends match by MAC (or one exact, unique name); unmatched neighbours are counted, not drawn
- [x] **Integrations page.** Product picker with limitations, an endpoint prefilled from the documented default, password-type credential fields never prefilled, an enable dialog with the read-only confirmation, collection summaries and warnings.
- [x] **Audit events** for create, update, credentials set/delete, test, enable (and refused enable), disable, collect and delete.

## Tests
- Backend: **184 passed** (27 new: HTTP client safety, secret store, Meraki flows and enable rules, secret non-disclosure, scope filtering, LLDP links, client contradiction, rotation, TLS failure, Catalyst parsing, SNMP parsing, scope and key rules, gate).
- Frontend: **39 passed** (3 new: password fields and no secret echo, the read-only confirmation gate, the add-integration flow).
- `pip-audit` including the optional dependencies: no known vulnerabilities.

## Not verified (important)
- **No real controller or switch has been contacted.** All three adapters were
  tested only with mocked responses. Before relying on them, test against the
  hotel's actual platform:
  - **Meraki:** confirm the organization ID, a read-only admin, and that `lldpCdp`
    and client fields match the API version in use.
  - **Catalyst 9800:** YANG field names vary between IOS-XE releases. Confirm
    `capwap-data`, `common-oper-data`, `dot11-oper-data` and `sisf-db-mac` paths and
    fields on the controller. RESTCONF often needs privilege 15; restrict it to
    read with AAA/NACM, or don't use this adapter.
  - **SNMP:** the PySNMP transport has not run against a real agent. Configure a
    read-only view limited to LLDP-MIB, CISCO-CDP-MIB and IF-MIB.
- Meraki is a cloud API. Using it needs outbound HTTPS from the SPECTR computer;
  inventory data is not sent there, only GET requests are made.
- DPAPI protects against other Windows accounts and copied files, not against
  malware running as the same user.
