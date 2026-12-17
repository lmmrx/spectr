# SPECTR Threat Model

Scope: the SPECTR backend and UI running on one operator machine inside an
authorized hotel network. Method: assets, trust boundaries, then threats with
mitigations (STRIDE-style). Status reflects the code as of Phase 5 (v0.5.0).
Rows marked "Phase 1" were implemented in Phase 1 and are still in place.

## Assets

| Asset | Why it matters |
|---|---|
| Network inventory (IPs, MACs, hostnames, vendors) | Reveals the hotel's internal layout; guest device data is personal data. |
| Approved scopes | Define what SPECTR is permitted to probe. Tampering could cause unauthorized scanning. |
| Audit log | Accountability for who scanned what. |
| Future integration credentials (Phase 4) | Read-only, but still give access to controller data. |
| The operator machine | SPECTR runs Nmap; a compromised SPECTR could probe on the operator's behalf. |

## Trust boundaries

1. **Browser ↔ backend.** Other websites open in the same browser are hostile.
2. **Backend ↔ Nmap process.** Arguments go out; untrusted XML comes back.
3. **Network devices ↔ SPECTR.** Hostnames (reverse DNS), MAC vendor strings,
   service names and, later, SNMP/LLDP data are attacker-controllable.
4. **Operator ↔ SPECTR.** The operator is trusted but can make mistakes
   (typos in CIDRs, scanning the guest network by accident).
5. **Local filesystem.** Database, logs and future secrets files.

## Threats and mitigations

| # | Threat | Mitigation | Status |
|---|---|---|---|
| T1 | A malicious website uses the operator's browser to call the local API (CSRF) and start scans. | `SameSite=Strict` HttpOnly session cookie; CSRF token header required on mutations; Origin allow-list; restrictive CORS. | Phase 1 |
| T2 | DNS rebinding makes a hostile domain resolve to 127.0.0.1. | Trusted-Host middleware accepts only `127.0.0.1` / `localhost`. | Phase 1 |
| T3 | Other LAN hosts reach the API. | Loopback-only bind; startup refuses non-loopback hosts in this version. | Phase 1 |
| T4 | Operator typo scans a wrong or huge range. | CIDR normalization, size cap (default 1024 addresses, hard floor /16), public/special ranges rejected, approved-scope check, preview showing exact target, typed re-confirmation, signed one-time preview token. | Phase 1 |
| T4a | One-click "Discover devices" scans a network the operator has no permission for. | **Accepted risk (owner decision, 2026-10-28):** Discover devices auto-approves the network this computer is directly attached to (narrowed to the /24 around it), without a permission prompt. Limited to private ranges, the size cap, host discovery only, one scan at a time; every auto-approval is audited (`scope.auto_local`). Ranges typed manually still need explicit approval. | Accepted |
| T5 | Scope silently grows (e.g. a /24 approval used for a /23 scan). | Target must be `subnet_of` an approved scope; checked at preview **and** at start. | Phase 1 |
| T6 | Command injection via target or options. | Target parsed by `ipaddress` and re-serialized; Nmap called with an argument list, `shell=False`; no user-supplied free-form arguments. | Phase 1 |
| T7 | Malicious/huge XML (entity expansion, external entities, memory exhaustion). | `defusedxml` with entities and external references forbidden; stdout capped (default 20 MB); streamed parsing; malformed XML yields partial results flagged incomplete. | Phase 1 |
| T8 | Stored XSS / log injection via hostnames, vendors, banners. | Control characters stripped, lengths capped, MAC/IP strictly validated; React escapes output (Phase 2); never rendered as HTML. | Phase 1 (backend) |
| T9 | Runaway scans (DoS on hotel network or operator machine). | One scan at a time; conservative timing (`-T3`, `--max-rate`, `--max-retries 1`, `--host-timeout`); overall timeout; cancel; output cap. | Phase 1 |
| T10 | Duplicate or overlapping jobs. | Manager refuses a second job while one runs (HTTP 409). | Phase 1 |
| T11 | Crash leaves jobs "running" forever. | On startup, stale jobs are marked `interrupted`, results incomplete. | Phase 1 |
| T12 | Secrets leak into logs or UI. | Redacting log filter (passwords, tokens, `Authorization`, community strings); no secrets stored in Phase 1; integration secrets kept in a separate file in Phase 4. | Phase 1 (filter) |
| T13 | Stack traces leak internals. | Generic 500 response with error id; detail only in local log. | Phase 1 |
| T14 | Wrong conclusions: missing devices treated as offline; IP reuse merges two devices. | "Not seen" semantics; conservative identity rules; IP-only devices labelled unconfirmed. | Phase 1 |
| T15 | Invented topology misleads operators. | Edges require evidence records with source, timestamp, verification state, confidence. No subnet/SSID-based inference. Unmatched LLDP/CDP neighbours are counted, not drawn. | Done (Phases 2–4) |
| T16 | Privacy: guest device data over-collected or exported carelessly. | Only inventory fields collected; no payloads; controller client import off by default; devices age out after 90 days; deletion controls; export needs a sensitivity acknowledgement; CSV formula injection prevented. | Done (Phase 3) |
| T17 | Integration writes to network equipment. | HTTP client has GET only; SNMP layer has GET/WALK only; no write code path exists. Read-only accounts required and confirmed. | Done (Phase 4) |
| T18 | Supply-chain risk in dependencies. | Exact pins (including transitive); `pip-audit` / `npm audit` clean at release; licence review in DEPENDENCIES.md. | Done (Phase 5 review) |
| T20 | Integration credentials leak (files, logs, UI, backups). | Separate secrets file outside DB and repo; DPAPI on Windows, 0600 elsewhere; write-only API; redacted logs; not included in backups; rotation and removal. | Done (Phase 4) |
| T21 | Credentials sent to a wrong or malicious host (open redirect, misconfigured endpoint, MITM). | https only; TLS verified (no off switch); Meraki restricted to documented hosts; manual redirect handling limited to allowed hosts; no credentials in URLs. | Done (Phase 4) |
| T22 | Integration imports data outside the authorized scope. | Only devices whose IP is in an approved scope are imported; SNMP targets must be inside an approved scope at test and collect time. | Done (Phase 4) |
| T23 | Floor estimates mistaken for facts. | Only from fresh, non-contradicted controller associations to APs placed on floors by an admin; always labelled "estimated". Never from IP or signal strength. | Done (Phase 5) |
| T24 | Restore of a tampered or wrong database. | Restore requires SPECTR stopped, a typed confirmation, an SQLite integrity check and SPECTR schema check; it keeps the previous DB. | Done (Phase 5) |
| T19 | Local malware or other local users read the database. | Data directory in the user's profile; POSIX `0700/0600` permissions. Full-disk encryption recommended. Not fully mitigable by SPECTR. | Partial |

## Out of scope / residual risks

* A fully compromised operator account can do anything SPECTR can.
* Any process on the operator machine can obtain a session from `/api/session`.
  The API is protected against *remote websites*, not against local malware.
* Nmap itself runs with whatever privileges the operator grants it.
* SPECTR cannot see devices behind client isolation, firewalls or VLANs it is not
  attached to, and will not try to bypass them.

## Authorization note

Holding the guest Wi-Fi password is **not** authorization to scan hotel networks.
Before approving any scope, the operator should have written permission from the
hotel's network owner naming the subnets and time windows. SPECTR records each
approval in the audit log but cannot verify the paperwork.
