# Test Procedure

Two parts: automated tests (any machine, no network), then a short manual
acceptance run on the deployment machine against **one approved, test-sized range**.

## 1. Automated tests

```bash
cd backend
.venv/bin/python -m pytest            # Windows: .venv\Scripts\python -m pytest
cd ../frontend
npm test
npx tsc -b
npm run build
```

Expected: all tests pass. The backend suite blocks every external process
(except the Python interpreter, used to emulate Nmap) and every non-loopback
connection. A test that tried to scan or reach the network would fail. Coverage
by area:

| Area | Files |
|---|---|
| Scope validation, confirmation, preview tokens | `test_scope.py`, `test_api.py` |
| Nmap runner: timeout, cancel, output cap | `test_runner.py` |
| XML parsing: malformed, hostile, entity attacks | `test_parser.py` |
| Identity rules: duplicates, changing IPs, missing/randomized MACs | `test_inventory.py` |
| Job manager: busy, cancel, interrupted, failure modes | `test_manager.py` |
| API security: session, CSRF, Origin, Host, headers, rate limit, errors | `test_api.py` |
| Topology: no invented edges, stale and contradictory evidence | `test_topology.py` |
| Changes, monitoring, retention, export, deletion, merge | `test_phase3.py` |
| Integrations: read-only client, secrets, enable rules, Meraki/Catalyst/SNMP mocks | `test_integrations.py` |
| Floors, estimated client location, backup/restore | `test_phase5.py` |
| Redaction, migrations, loopback-only bind, interface detection | `test_misc.py` |
| UI: confirmations, escaping, demo labelling, charts, credentials handling | `frontend/src/test/*` |

## 2. Manual acceptance (deployment machine)

Use a small range you are authorized to scan, ideally a lab or staff VLAN /28.

1. **Startup.** Run `python -m spectr`. Open http://127.0.0.1:8765. Overview shows
   "Listening on 127.0.0.1", Nmap found, and no scans.
2. **Not exposed.** From another device, try `http://<host-ip>:8765`. It must fail.
3. **Refusals.** On Scans, preview `8.8.8.0/24` (public), then `10.0.0.0/8` (too
   large), then your test range before approving it. All three are refused, and
   Security & audit shows the denials.
4. **Approve.** Approve the test range by typing it twice. Check the audit entry.
5. **Preview and confirm.** Preview the range. Check the interface, address count
   and exact command. In the dialog, type a wrong target: Start stays disabled.
   Type the right one and start.
6. **Stop.** Start a second scan and press **Stop scan**. It ends `cancelled`,
   with partial results labelled incomplete.
7. **Inventory.** Open a device and confirm "Why this device is listed" links to
   the scan. With raw-socket privileges on the same segment, MACs and vendors
   appear; without them, devices are "IP only (unconfirmed)".
8. **Map.** The map shows devices with **no connections** unless evidence exists.
   `#/map/demo` shows illustrative data under a demo banner.
9. **Compare.** Run the same scan again; scan detail shows the comparison.
10. **Monitoring** (optional). Monitor one device and turn it on (type `ENABLE`).
    Press **Check now**. Restart SPECTR: monitoring shows as paused.
11. **Integrations** (only with a real, read-only account). Add the integration,
    store credentials, **Test connection**, enable it with the read-only
    confirmation, **Collect now**. Confirm only in-scope devices were imported,
    then check that the API key appears nowhere in `logs/`.
12. **Floors.** Create the building (5 floors), place one AP. If a controller
    integration reports clients, they appear as "estimated" on that floor.
13. **Data.** Export JSON (accept the warning). Delete one device. Run
    `python -m spectr backup <folder>` and `python -m spectr verify <file>`.
14. **Restore drill.** Stop SPECTR, run `python -m spectr restore <file>`, type
    `RESTORE`, start SPECTR, and confirm the data is back.

Record the date, operator, SPECTR version and any deviations.
