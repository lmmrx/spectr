# SPECTR Architecture

SPECTR is a self-hosted, local-first network discovery and inventory tool. It is
built for one authorized site (a five-storey hotel using Cisco Wi-Fi) and runs on
a single operator workstation or a small dedicated host. Nothing in the runtime
depends on a paid or cloud service.

## Design principles

1. **Safe by default.** The backend binds to `127.0.0.1`, never scans on startup,
   and refuses any target that is not inside an explicitly approved scope.
2. **Report what was observed, not what is assumed.** Every device row links to
   the observations that created it. Topology edges (Phase 2+) must carry evidence.
   A host that does not answer is "not seen", never "offline".
3. **Untrusted input everywhere.** Hostnames, MAC vendors, banners, SNMP strings
   and Nmap XML are sanitized and length-limited before storage. They are never
   executed or interpreted.
4. **Small, separate modules.** Discovery, scope authorization, inventory,
   storage, API and frontend live in separate packages with narrow interfaces.

## Runtime components

```
+---------------------------- operator machine ----------------------------+
|                                                                           |
|  Browser (React UI, Phase 2)  --HTTP-->  FastAPI backend (127.0.0.1:8765) |
|                                          |                                |
|                                          +-- scope service  (authorize)   |
|                                          +-- scan manager   (1 worker)    |
|                                          |     +-- nmap runner (subprocess,|
|                                          |         arg list, timeouts,    |
|                                          |         output cap, cancel)    |
|                                          +-- nmap parser (defusedxml)     |
|                                          +-- inventory service (merge)    |
|                                          +-- audit log                    |
|                                          +-- SQLite (WAL) via SQLAlchemy  |
|                                                                           |
+---------------------------------------------------------------------------+
            |
            | Nmap probes, only to approved, operator-confirmed CIDRs
            v
      Hotel management / staff networks the operator is authorized to scan
```

## Backend package layout (`backend/spectr`)

| Package | Responsibility |
|---|---|
| `config.py` | Settings from environment (`SPECTR_*`) with safe defaults. |
| `logging_setup.py` | Rotating log files and a secret-redacting log filter. |
| `db/` | SQLAlchemy models, engine/session setup, UTC datetime type. |
| `migrations/` | Alembic migration scripts (run automatically at startup). |
| `scope/` | CIDR validation, approved-scope checks, signed one-time scan previews. |
| `discovery/` | Interface detection (psutil), Nmap argument builder, subprocess runner, safe XML parser, input sanitizers. |
| `inventory/` | Turns parsed hosts into device observations; conservative identity matching; classification with confidence. |
| `scanning/` | Scan job manager: single bounded worker, cancellation, timeouts, recovery after interruption. |
| `audit.py` | Administrative audit events. |
| `api/` | FastAPI app, security middleware, session/CSRF, routes, response schemas. |
| `topology/` | Evidence-based edges; verification state derived from evidence on every read. |
| `monitoring/` | Optional reachability checks and the background worker (monitoring ticks, daily retention). |
| `maintenance/` | Retention, export, deletion, merge, backup/restore. |
| `integrations/` | Read-only adapters (Meraki, Catalyst 9800, SNMP LLDP/CDP), HTTPS client, secret store, enable rules. |
| `settings_store.py` | Operator settings in the DB (monitoring, retention, integration configs). Never secrets. |

## Scan lifecycle

1. Operator opens **Interfaces**: SPECTR lists local IPv4 interfaces and proposes
   each attached subnet. A proposal is only a suggestion.
2. Operator **approves a scope** (for example `10.20.0.0/24`, label "Staff VLAN").
   The request must repeat the normalized CIDR exactly (`confirm_cidr`). This is
   audited.
3. Operator requests a **scan preview** for a target CIDR. SPECTR validates it,
   checks that it is inside an approved scope, and returns interface, local
   address, CIDR, address count, scan type, exact Nmap arguments, warnings, and a
   signed one-time `preview_token` valid for 5 minutes.
4. Operator **starts the scan**, sending the token and typing the target CIDR
   again (`confirmed_target`). SPECTR re-checks the scope, refuses if another
   scan is running, records who started it, and runs Nmap in a worker thread.
5. The runner enforces an overall time limit, an output-size cap and
   cancellation. Results (including partial results) are parsed and stored.
   The job ends as `completed`, `cancelled`, `timed_out`, `failed` or
   `interrupted`; only `completed` jobs with fully parsed output are marked
   `results_complete = true`.
6. On application startup, any job left `queued`/`running` is marked
   `interrupted`. On shutdown, the running scan is cancelled.

## Device identity rules

Device identity is conservative, because DHCP reassigns addresses and phones use
randomized MACs.

| Evidence available | Identity key | Notes |
|---|---|---|
| MAC address | `mac:<MAC>` | Strongest. Randomized (locally administered) MACs are flagged; they may change per network or over time. |
| No MAC, hostname | `ip-host:<ip>\|<hostname>` | Same IP *and* same name are required. |
| IP only | `ip:<ip>` | Placeholder labelled "identity unconfirmed". Never merged into a MAC-identified device automatically. |

A MAC-identified device keeps its IP history (`ip_observations`), so a changed
DHCP lease shows as a new address for the same device. A device is never merged
with another based on IP address alone.

MAC addresses are only visible when the scanner is on the same layer-2 segment
and Nmap has raw-packet privileges. Routed subnets and unprivileged scans yield
IP-only results; the UI and API say so.

## Data model (all phases, created in the first migration)

`buildings`, `floors`, `subnets` (approved scopes), `scan_jobs`, `devices`,
`interfaces`, `ip_observations`, `device_observations`, `topology_edges`,
`edge_evidence`, `metric_samples`, `location_assignments`, `audit_events`.

Credentials are **not** stored in this database. Future integration secrets will
live in a separate file outside the repository (Phase 4).

## Local web security

* Bind to loopback only. This version refuses to start on any other address,
  because remote access needs authentication that is not yet implemented.
* Trusted-Host check (blocks DNS-rebinding), Origin allow-list, restrictive CORS.
* Session cookie (`HttpOnly`, `SameSite=Strict`) plus double-submit CSRF token
  header on every state-changing request.
* Security headers (CSP `default-src 'self'`, `nosniff`, `frame-ancestors 'none'`,
  `no-referrer`, `no-store` on API responses).
* Request body size limit and per-client rate limits on mutating routes.
* Generic error responses with an error id; details stay in the local log.
* Interactive API docs (`/docs`) are disabled because they load assets from a CDN.

## Phase plan

| Phase | Scope |
|---|---|
| 1 | Project structure, database, interface detection, scope approval, explicit scan confirmation, Nmap discovery, device inventory, audit events. |
| 2 | React dashboard; React Flow map that draws only evidence-backed edges. |
| 3 | Scan history views, reachability monitoring, change tracking, evidence records UI, retention, export/delete. |
| 4 | Integration interface; Meraki / Catalyst / SNMP / LLDP-CDP adapters against mocked responses. |
| 5 | Building/floor views, hardening review, dependency review, backup/restore docs. |
| 6 | React Native mobile companion (requested 2026-10-28). See below. |

## Frontend (Phase 2)

`frontend/` is a React + TypeScript app built with Vite. In production the
backend serves `frontend/dist` from the same origin, so no CORS is needed. Hash
routing (`#/devices/12`) avoids server-side route fallbacks. The map uses React
Flow. `map/toFlow.ts` converts API topology to graph elements and **never adds
edges of its own**. Built-in demo data (`map/demoTopology.ts`) is shown only when
the operator switches it on (or opens `#/map/demo`), always under a demo banner.
It is never stored in the database.

## 3D map (integrated dollhouse)

The **3D map** page (`#/map3d`) shows a building from *Buildings & floors* as a
low-poly dollhouse: exploded or assembled floors, waist-height cutaway walls,
furniture, a mascot tour, a minimap, and device trays.

* **Data.** Live, from `GET /api/sites/buildings/{id}/scene`: devices, types,
  placements, controller floor estimates, and evidence-backed links between
  placed devices. Every device appears exactly once: pinned in a room, or in
  one tray (not yet placed, on a floor with no position, roaming, unidentified,
  or in another building).
* **Layouts.** Each building stores a schematic layout (`buildings.layout`:
  rooms, doors, furniture, tour). Without one, an open-plan default (one room
  per floor) is generated. Templates: `home` (2 floors), `apartment` (one
  furnished apartment repeated on every floor, stairs in its storage room when
  there is more than one floor; new 1-floor and 3+-floor buildings start with it)
  and `open_plan`. A `layout.json`, including one from the standalone dollhouse
  (with IP-based placements), can be imported. Limits: 400 rooms, 1200 furniture
  items, 400 tour points, 512 KB compact JSON; the layout route alone accepts
  request bodies up to 1 MB (every other route keeps the 64 KB cap) so a
  pretty-printed `layout.json` can be imported. `spectr/sites/layout.py` validates every
  layout: overlapping rooms, furniture outside its room, doors off a wall, and
  a tour that walks through walls, furniture or a stairwell are all rejected,
  with the full list.
* **Placement.** An operator places *fixed* devices (not randomized-MAC, not
  unidentified) at a position in a room (`location_assignments.room/x/z/tentative`,
  migration 0004). Positions are validated against the room box and stairwell.
  A layout change that would strand placed devices needs explicit confirmation,
  and then only removes their room position (the floor is kept). All changes
  are audited.
* **Rendering.** `frontend/src/dollhouse/engine.ts` (three.js) is loaded on
  demand, so the rest of the app stays light. Links are drawn as curves
  labelled "not a cable route". No Wi-Fi readings or camera views are drawn:
  none are recorded.

## Planned: React Native mobile companion (Phase 6)

A phone app would be a remote control for the SPECTR host. It cannot scan itself.
That means the backend must accept connections from the LAN, which the current
version refuses. Before Phase 6, an explicit, off-by-default "LAN access" mode
needs:

* TLS with a locally generated certificate, pinned by the app
* one-time device pairing (QR code shown on the host) issuing a per-device token
* token revocation, short session lifetimes, audit of every remote action
* a bind-address allow-list, and a firewall guide that limits it to the staff or
  management VLAN, never guest Wi-Fi
* the same scope, preview and typed-confirmation rules as the web UI

The map would need a React Native-compatible renderer (for example react-native-svg),
because React Flow is web-only.
