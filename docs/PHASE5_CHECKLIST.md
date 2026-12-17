# Phase 5 Checklist and Review

Goal: building/floor visualization, hardening, dependency review, backup/restore
and documentation.

## Implemented
- [x] **Buildings and floors.** Create a building (default 5 floors; lowest floor 1 or ground), rename floors, delete (placements cascade). Audited.
- [x] **Manual placement.** Administrators place access points and switches (network equipment only) on floors, with an optional note on where. Placing a client is refused.
- [x] **Estimated client floor.** Shown only when a fresh, non-contradicted **controller** association links the client to an AP placed on a floor; the newest association wins when a client roams. Always labelled "estimated", with the AP and time. Never from IP address, signal strength, manual evidence, or stale or contradicted data.
- [x] **Floor-stack UI.** Top floor first, equipment chips, expandable estimated clients; the device page shows a documented or estimated location.
- [x] **Backup and restore CLI** (`python -m spectr backup | verify | restore`):
  - backup uses the SQLite online backup API (safe while running), never overwrites, and is verified after writing
  - restore refuses while SPECTR is running, needs a typed `RESTORE`, checks integrity and the SPECTR schema, and keeps the previous DB
  - integration credentials are excluded by design
- [x] **Hardening.** Added `X-Permitted-Cross-Domain-Policies: none`; the `Server` header stays suppressed. Reviewed the CSP, loopback-only bind, CSRF/Origin/Host checks, secret handling and redaction.
- [x] **Dependency review.** All packages at their latest release except TypeScript (5.9 kept on purpose); no known vulnerabilities (pip-audit, npm audit); licences documented.
- [x] **Optional Docker Compose.** Non-root user; Nmap with file capabilities; host network but still bound to 127.0.0.1; read-only root filesystem; all capabilities dropped except NET_RAW/NET_ADMIN.
- [x] **Documentation.** OPERATIONS.md (install, autostart, backup/restore, update, audits, rotation, uninstall, troubleshooting), SECURITY_CHECKLIST.md, TEST_PROCEDURE.md; README, THREAT_MODEL, ARCHITECTURE and DEPENDENCIES updated.
- [x] Version bumped to 0.5.0. All placeholder pages are gone.

## Tests
- Backend: **194 passed** (10 new: floors, placement rules, estimate rules including stale, contradicted, manual and roaming cases, cascade, backup/verify/restore, CLI, headers).
- Frontend: **39 passed** (new floors-page test replaces the old placeholder test).
- `tsc -b` clean; production build OK.
- Visual check in headless Chrome with synthetic data (floors page, integrations page).
- `docker compose config` validates. **The image build was not run**, because the Docker daemon was not running on the development PC.

## Known limitations (whole project)
- **No real scan has been run.** Nmap is not installed on the development PC, and
  no network was authorized. Do the manual acceptance run in TEST_PROCEDURE.md on
  the deployment machine.
- **The integrations are unverified against real equipment.** See
  PHASE4_CHECKLIST.md.
- **IPv4 only.**
- **No UI login.** Remote access is refused rather than half-implemented. Any local
  process can create a session.
- **The floor view is a stack of floors, not floor plans.** There are no drawn
  maps or AP positions.
- **Results and in-memory state.** Scan results are saved at the end of a scan,
  so a killed process loses that scan. Sessions and monitoring status reset on
  restart.
- **The React Native mobile companion is not started** (Phase 6). It requires
  designing authenticated LAN access first.
