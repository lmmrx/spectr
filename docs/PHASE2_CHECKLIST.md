# Phase 2 Checklist and Review

Goal: React dashboard and an interactive topology graph with no invented edges.

## Backend additions
- [x] `topology/service.py`: edges exist only with evidence; `add_evidence` is the only way to create one
- [x] Verification derived on every read: verified / unverified / stale / contradicted, with confidence and a written explanation
- [x] Only LLDP/CDP/controller evidence can verify, and only for the relationship types it observes; `inferred`/`unknown` never verify
- [x] Edge rows with no evidence are hidden and counted
- [x] `GET /api/topology`, `GET /api/topology/edges/{id}`, `GET /api/overview`
- [x] Setting `SPECTR_TOPOLOGY_STALE_AFTER_HOURS` (default 72)

## Frontend
- [x] React 19 + TypeScript + Vite, served by the backend from the same origin
- [x] Session bootstrap, CSRF header on mutations, automatic re-bootstrap after backend restart
- [x] Overview: numbers from the API only; getting-started steps; visibility notice
- [x] Devices: search, identity labels, randomized-MAC flag, detail panel with "why this device is listed", IP history and observations
- [x] Approved scopes: interface suggestions (fill only), client-side preview of the normalized range, typed confirmation, permission checkbox, revoke with confirmation
- [x] Scans: review step shows target, interface, local address, count, scope, exact command, warnings, expiry; typed confirmation dialog; live status; stop button; history and detail
- [x] Network map: React Flow; colour = relationship, line pattern = verification, labels in words; edge and node inspection; option to hide unconnected devices; layered layout
- [x] Demo mode: off by default, banner, dashed purple demo nodes, never stored
- [x] Topology evidence page with per-edge evidence records
- [x] Security & audit page
- [x] Monitoring, Buildings & floors, Integrations pages say "Not implemented yet"
- [x] Light and dark themes, keyboard focus styles, skip link, accessible components

## Tests
- Backend: **128 passed** (adds stale, contradictory, invalid and missing evidence; discovery never creates edges)
- Frontend: **30 passed** (CSRF and session handling, error codes, typed confirmation gating, preview content, scope confirmation, no invented edges, demo labelling, hostile-hostname escaping, unimplemented pages, overview)
- `tsc -b` clean; `npm audit` 0 vulnerabilities; `pip-audit` no known vulnerabilities
- Manual check: built UI served by the backend and viewed in headless Chrome (overview, scopes, scans, empty map, demo map)

## Security review
* Untrusted strings are rendered only as React text, never as HTML. A test injects
  `<img onerror>` and checks that no element is created.
* The bundle makes no third-party requests. CSP `script-src 'self'` and
  `connect-src 'self'` enforce this. `style-src` allows inline styles, which React
  Flow needs for positioning.
* Client-side checks (CIDR preview, disabled buttons) are convenience only. The
  backend repeats every check.
* Demo data cannot be mistaken for real data: it is behind a switch, under a
  banner, and every node is marked "DEMO".

## Known limitations
* No connection evidence exists yet. LLDP/CDP/controller collectors are Phase 4,
  so real maps currently show devices without connections. This is intended.
* The layout is a simple layered layout. Large graphs (hundreds of devices) work
  but will be dense.
* The JS bundle is about 550 kB (172 kB gzipped). That is fine for a local app;
  the map could be code-split later.
* Not yet tested with a screen reader. Built on accessible primitives, with focus
  styles, but not formally audited.
* React Native: deferred to Phase 6 by decision on 2026-10-28.
