# SPECTR Dependencies

All runtime dependencies are free and open source. None needs an account, a
licence key, or network access after installation. Versions are pinned exactly in
`backend/requirements.txt` (and, from Phase 2, `frontend/package-lock.json`).

Last reviewed: 2026-10-28 (Phase 5 release review). Every pinned package is at
its latest release except TypeScript (5.9.3 kept on purpose; see below).
`pip-audit` (runtime, optional and dev) and `npm audit` (all) report no known
vulnerabilities.

## Backend runtime (installed, Phase 1)

| Package | Version | Licence | Purpose | Notes |
|---|---|---|---|---|
| FastAPI | 0.162.0 | MIT | HTTP API | Actively maintained. |
| Starlette | 1.10.0 | BSD-3-Clause | ASGI toolkit (FastAPI dependency) | |
| Uvicorn | 0.54.0 | BSD-3-Clause | ASGI server | Bound to 127.0.0.1 by SPECTR. |
| Pydantic | 2.14.1 | MIT | Validation, schemas | |
| pydantic-settings | 2.16.2 | MIT | Settings from env vars | |
| SQLAlchemy | 2.1.6 | MIT | ORM, parameterized queries | |
| Alembic | 1.20.1 | MIT | Database migrations | |
| psutil | 7.2.2 | BSD-3-Clause | Local interface detection | |
| defusedxml | 0.7.1 | PSF-2.0 | Safe XML parsing of Nmap output | Stable; last release 2021, but small and widely used. Re-check if the stdlib gains equivalent protections. |
| SQLite | bundled with Python | Public domain | Database | No server needed. |

## Backend development / test only

| Package | Version | Licence | Purpose |
|---|---|---|---|
| pytest | 9.2.0 | MIT | Tests |
| httpx | 0.28.1 | BSD-3-Clause | FastAPI TestClient transport |
| pip-audit | 2.10.1 | Apache-2.0 | Vulnerability audit (queries the PyPI advisory DB; needs network when *run*, not at runtime) |
| pip-licenses | 5.5.5 | MIT | Licence report |

## External tool

| Tool | Licence | Notes |
|---|---|---|
| Nmap (7.9x) | Nmap Public Source License (NPSL, based on GPLv2 with extra terms) | Free to install and use. SPECTR does **not** bundle or redistribute Nmap; it calls the operator-installed binary as a separate process. Redistributing Nmap inside a commercial product needs a separate licence. |
| Npcap (Windows only) | Npcap License (proprietary freeware) | Needed by Nmap on Windows for raw packets / MAC discovery. **Limitation:** the free edition allows installation on up to 5 systems and has conditions on commercial use. Review the licence for hotel use, or run SPECTR on Linux, where libpcap is BSD-licensed and no such limit applies. |

Without raw-packet privileges Nmap falls back to TCP connect probes for host
discovery, and MAC addresses are not reported.

## Frontend (installed, Phase 2)

Exact pins in `frontend/package.json`, full tree in `package-lock.json`.
`npm audit` → 0 vulnerabilities (2026-10-28).

| Package | Version | Licence | Runtime? | Notes |
|---|---|---|---|---|
| React / React DOM | 19.3.1 | MIT | yes | |
| @xyflow/react (React Flow) | 12.12.0 | MIT | yes | MIT core only; no "Pro" features. Its small attribution link is kept, as the project asks. |
| react-aria-components | 1.22.1 | Apache-2.0 | yes | Accessible buttons, fields, dialogs, switches. |
| Vite | 8.3.5 | MIT | build only | The production build is static files served by the backend. |
| @vitejs/plugin-react | 6.1.2 | MIT | build only | |
| TypeScript | 5.9.3 | Apache-2.0 | build only | 5.9 chosen over 7.0 for proven `tsc` compatibility. |
| Vitest | 5.0.5 | MIT | test | |
| jsdom | 30.1.3 | MIT | test | |
| @testing-library/react, dom, user-event, jest-dom | 16.3.3, 10.4.2, 14.6.8, 7.0.1 | MIT | test | |
| Recharts | 3.10.1 | MIT | yes | Monitoring charts (Phase 3). |

The built UI uses system fonts and makes requests only to its own origin
(checked by scanning the bundle and enforced by CSP `connect-src 'self'`).

## Optional backend (`requirements-optional.txt`)

| Package | Version | Licence | Purpose | Notes |
|---|---|---|---|---|
| PySNMP (LeXtudio fork) | 7.1.30 | BSD-2-Clause | SNMP LLDP/CDP integration | The original project is unmaintained; the `pysnmp` name on PyPI is now the maintained fork. Only GET/WALK are used. Not tested against a real agent. |
| pyasn1 | 0.6.5 | BSD-2-Clause | PySNMP dependency | |

The Meraki and Catalyst integrations use only the Python standard library
(`urllib`, `ssl`): no extra dependency.

## Container (optional, untested build)

| Item | Licence | Notes |
|---|---|---|
| `python:3.12-slim-bookworm`, `node:24-bookworm-slim` base images | Debian/PSF/MIT components | Pin by digest for reproducible builds. |
| Debian `nmap` package | NPSL | Same terms as above. |

## Not used / planned

| Package | Notes |
|---|---|
| zeroconf (LGPL-2.1) | Considered for passive mDNS discovery; not added. Discovery stays operator-initiated. |
| React Native / Expo (MIT) | Phase 6 mobile companion; needs an authenticated LAN mode first (see ARCHITECTURE.md). |

## Auditing

```bash
# Backend
cd backend
.venv/bin/python -m pip_audit -r requirements.txt     # Windows: .venv\Scripts\python
.venv/bin/python -m piplicenses --from=mixed --format=markdown

# Frontend (Phase 2+)
cd frontend
npm audit --omit=dev
```

Run audits before each release and after any dependency change. Audits need
internet access; the running application does not.
