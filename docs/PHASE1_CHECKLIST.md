# Phase 1 Checklist

Goal: project structure, database, interface detection, explicit scan
confirmation, Nmap discovery and device inventory, with tests that never touch the
real network.

## Structure and storage
- [x] `backend/` Python package with separate `config`, `db`, `scope`, `discovery`, `inventory`, `scanning`, `api` modules
- [x] Exact version pins (`requirements.txt`, `requirements-dev.txt`)
- [x] SQLAlchemy models for every entity in the brief (devices, interfaces, IP observations, subnets, scan jobs, device observations, topology edges, edge evidence, metric samples, buildings, floors, location assignments, audit events)
- [x] Alembic initial migration, applied automatically at startup
- [x] SQLite with WAL, foreign keys on, UTC timestamps
- [x] Data directory in the user profile; restrictive permissions on POSIX

## Safe defaults
- [x] Binds to 127.0.0.1; refuses non-loopback bind in this version
- [x] No scans on startup; no scheduler
- [x] Trusted-Host check, Origin allow-list, restrictive CORS
- [x] Session cookie + CSRF header on mutations
- [x] Security headers, body-size limit, rate limit on mutations
- [x] Generic error responses; `/docs` disabled
- [x] Rotating logs with secret redaction

## Scope authorization
- [x] Interface detection and subnet proposals (psutil)
- [x] CIDR validation/normalization; IPv4 only; reject special, public and oversized ranges
- [x] Approving a scope requires repeating the exact normalized CIDR; audited
- [x] Scope revocation; audited
- [x] Scan preview shows interface, local address, CIDR, address count, scan type, exact Nmap arguments, warnings
- [x] Signed, one-time, expiring preview token; start requires typed target confirmation
- [x] Scope re-checked at start; never expanded

## Discovery
- [x] Nmap argument builder (host discovery; optional light TCP service check behind a disabled-by-default setting)
- [x] Subprocess runner: arg list, no shell, overall timeout, output cap, cancellation, terminate→kill
- [x] Safe streamed XML parsing (defusedxml), partial results on malformed output
- [x] Sanitization of hostnames, vendors, service names; strict MAC/IP validation; hosts outside the target dropped

## Scan jobs
- [x] Single bounded worker; HTTP 409 when busy
- [x] Cancel endpoint; stop on shutdown
- [x] Statuses: queued, running, completed, cancelled, timed_out, failed, interrupted; `results_complete` flag
- [x] Stale jobs marked `interrupted` on startup
- [x] Initiator, timestamps, target and outcome recorded; audit events

## Inventory
- [x] Device observations per scan (source, scan id, timestamps)
- [x] Conservative identity: MAC → IP+hostname → IP-only placeholder; never merge on IP alone
- [x] Randomized-MAC flag; IP history for DHCP changes
- [x] Classification with confidence and reason
- [x] Device list/detail API including "why this device appears" (its observations)

## Tests (mocked, no real scans)
- [x] Guard fixture that fails any test attempting to start a real subprocess
- [x] Invalid, oversized, special, public and unapproved ranges
- [x] Confirmation mismatch, expired/replayed preview tokens
- [x] Cancellation, timeout, output cap, busy rejection, interrupted recovery
- [x] Well-formed, malformed, truncated and hostile XML (entity expansion)
- [x] Duplicate hosts, changing IPs, missing and randomized MACs
- [x] API session/CSRF/Origin/Host enforcement
- [x] Secret redaction in logs
- [x] Migrations apply cleanly

## Deferred to later phases
- Frontend (Phase 2), monitoring/retention/export/delete (Phase 3), integrations (Phase 4), floors UI and backup guide (Phase 5).

---

# Phase 1 review (2026-10-28)

## Test results
`python -m pytest` → **114 passed** (Windows 11, Python 3.12.3). Every test ran with
the process and network guards active. `pip-audit -r requirements.txt` → no known
vulnerabilities.

Manual smoke test on the development PC: the server started on 127.0.0.1:8765,
ran no scan, served `/api/health`, issued a session, reported Nmap as not
installed, and listed the Wi-Fi interface on `192.168.128.0/19`, proposing only
the /24 around the host (`192.168.155.0/24`) because the attached network exceeds
the size limit. A request with `Host: evil.example` got HTTP 400. **No real scan
has been run.** Nmap is not installed on the development PC, and no scope was
authorized.

## Security review
* **Command execution:** Nmap is the only external program. Its arguments are
  built from fixed strings, integers from settings, and a re-serialized
  `ipaddress` network. No API field reaches the command line (extra request
  fields are rejected with 422).
* **Scope:** the approved scope is checked at preview and again at start. A preview
  token is HMAC-signed, expires after 5 minutes, works once, and binds the exact
  target, scan type and arguments.
* **Browser attacks:** Host allow-list (DNS rebinding), Origin allow-list,
  `SameSite=Strict` session cookie, CSRF header on mutations, CSP and framing
  headers. Residual risk: any *local* process can create a session (see threat
  model T19).
* **Parsing:** defusedxml blocks entity expansion and external entities (tested).
  Truncated output gives partial results flagged incomplete. Output is capped at
  20 MB.
* **Errors and logs:** generic 500 responses with an error id; secrets are
  redacted from logs and audit details.

## Known limitations
* No UI yet; operation is through the HTTP API.
* IPv4 only. IPv6 targets are rejected.
* MACs and vendors need raw-packet privileges on the same L2 segment. Otherwise
  devices are IP-tracked and marked "identity unconfirmed".
* IP-only placeholders may represent different physical devices over time.
  Manual merge/split comes in Phase 3.
* Results are stored when the scan ends. If the process is killed mid-scan, the
  job is marked `interrupted` with no results (not partial).
* Sessions and preview tokens are in memory, so a restart signs the operator out.
* Interface detection on Windows reports adapter names (such as "Wi-Fi"). These are
  shown for context only and are not passed to Nmap (`-e` is not used).
* Classification is a low-confidence hint (vendor OUI, randomized MAC, port 9100).
* No retention, export or deletion controls yet (Phase 3).
* Starlette 1.10 emits a deprecation warning recommending `httpx2` for its test
  client. It affects tests only; revisit when pinning for Phase 2.
