# Phase 3 Checklist and Review

Goal: historical scans, monitoring, evidence records and audit logs.

## Implemented
- [x] **Change tracking.** First seen, IP, hostname and vendor changes recorded per scan (`device_changes`, migration 0002).
- [x] **Scan comparison.** New, not seen and changed devices versus the previous completed scan of the same range. Only offered when both scans have complete results. Missing devices are "not seen", never "offline".
- [x] **Optional reachability monitoring:**
  - off by default; turning it on requires typing `ENABLE`; audited
  - **paused automatically at every start** (audited), so nothing probes until an operator resumes it
  - operator picks each device; capped at 256; target IP must be inside an approved scope when added *and* at every check
  - one Nmap `-sn -n` run per cycle (IPs validated as IPv4, argument list, timeouts, output cap, cancellation)
  - shared activity gate: a check and a scan never run at the same time (both directions tested)
  - failed checks (error, timeout, cancel, truncated output) record nothing against devices
  - "not responding" after one miss, "unreachable" only after N consecutive misses (configurable)
  - a different MAC answering at the IP is reported as `identity_mismatch`, not as reachable
  - "Check now" for one manual run
- [x] **Historical metrics.** Reachability and RTT samples; charts on the device page (Recharts) with 6 h / 24 h / 7 d / 30 d ranges, tooltips and a table view.
- [x] **Retention.** Configurable per record type; runs at startup and daily; old devices are deleted with all related data (guest privacy); audit log kept at least 90 days; scopes and settings are never deleted.
- [x] **Export.** JSON (choose sections) or CSV (devices). Requires an explicit "sensitive data" acknowledgement; audited; CSV cells are protected against spreadsheet formula injection; internal identity keys are not exported.
- [x] **Deletion.** Per device (type the device number) and "erase inventory" (type `ERASE INVENTORY`). Both keep scopes, settings and the audit log, and both are audited.
- [x] **Manual merge.** Operator-only; refuses different MACs; keeps the stronger identity so later scans do not create duplicates; moves observations, history, metrics and edges, combining duplicate edges.
- [x] **Evidence records.** Operators can document a connection, or a contradiction, from a cabling sheet. It is always source `manual`, so never "verified"; audited.
- [x] **Audit log.** Filters by action group and outcome (validated parameters).
- [x] **Data & privacy page** with an interim backup note.

## Chart design
Response time and reachability are separate charts; there is no dual axis. The
reachability strip encodes answered and missed checks by bar **height** as well as
colour, because the green/red pair failed the deuteranopia (red-green
colour-blindness) check in the palette validator. The response-time line uses the
validated reference blue (`#2a78d6` / `#3987e5`). Each chart has a written summary
and a table view.

## Tests
- Backend: **157 passed** (29 new). Covers change tracking, comparison, monitoring
  safety rules, retention, export, delete, erase, merge, manual evidence and audit
  filters.
- Frontend: **37 passed** (7 new). Covers the ENABLE confirmation, no "offline"
  wording, chart encoding and table view, the export acknowledgement, the erase
  phrase, the delete confirmation and audit filters.
- `npm audit`: 0 vulnerabilities (Recharts 3.10.1 added, MIT). `tsc` clean.
- Visual check in headless Chrome with synthetic sample data (monitoring page,
  device charts).

## Known limitations
- Monitoring follows the device's last known IP. If DHCP moves it, checks may hit
  another host; the MAC check catches this only when MACs are visible (same L2
  segment, raw-packet privileges).
- Without raw-packet privileges, Nmap `-sn` uses TCP probes to ports 80/443, so
  devices that filter those ports look "not responding".
- Merge has no undo (split); the audit log records what was merged.
- Retention deletes devices by last seen; a device that is only monitored stays
  "seen" while it answers checks.
- Monitoring and retention state ("last check") lives in memory and resets on restart.
