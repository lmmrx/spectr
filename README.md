# SPECTR

Self-hosted, local-first network discovery and inventory for an authorized site.
Free and open source to run: no cloud accounts, no paid services, no telemetry.

> **Status: Phases 1–5 complete (v0.5).** Local web dashboard; approved scopes;
> confirmed Nmap discovery; device inventory with change history; an
> evidence-only network map; optional reachability monitoring; retention, export
> and deletion; read-only Cisco Meraki / Catalyst 9800 / SNMP LLDP-CDP
> integrations; buildings and floors with a **3D dollhouse map**; backup and
> restore; and an audit log.
>
> **Not verified:** the integrations have only been tested with mocked responses,
> never against real equipment, and the Docker image build has not been run.
> **Not implemented:** the React Native mobile app (Phase 6), and any remote/LAN
> access to the UI.

SPECTR reports only what answered its probes. Client isolation, firewalls, VLANs
and sleeping devices hide hosts, so the inventory is never a complete list of the
hotel network.

## Before you scan

Get written permission from the hotel's network owner naming the subnets you may
scan. Knowing the Wi-Fi password is not permission. Guest networks normally
should **not** be scanned.

## Install (one time; needs internet)

Requirements: Python 3.12+, Nmap 7.9x.

**Linux (recommended for a dedicated host — no Npcap licence limits):**
```bash
sudo apt install python3 python3-venv nmap     # Debian/Ubuntu
cd spectr/backend
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

**Windows:**
1. Install Python 3.12+ from python.org.
2. Install Nmap from nmap.org (includes Npcap; read the Npcap licence — see `docs/DEPENDENCIES.md`).
3. In PowerShell:
   ```powershell
   cd spectr\backend
   python -m venv .venv
   .venv\Scripts\pip install -r requirements.txt
   ```

Then build the dashboard (needs Node.js 20+; only needed once per update):
```bash
cd spectr/frontend
npm ci
npm run build        # writes frontend/dist, which the backend serves
```

After this, SPECTR runs fully offline.

## Run

```bash
cd spectr/backend
.venv/bin/python -m spectr          # Windows: .venv\Scripts\python -m spectr
```

Open **http://127.0.0.1:8765** in a browser on the same computer. It listens there
only, and nothing is scanned at startup. Typical flow: **Approved scopes** → approve
a range → **Scans** → review → type the target to confirm → **Devices** /
**Network map**. To see how evidence-backed connections are drawn, open
`#/map/demo` (illustrative data, clearly marked).

Frontend development: run the backend, then `npm run dev` in `frontend/` and open
http://127.0.0.1:5173 (API calls are proxied to the backend).
Data (SQLite database, rotating logs) lives in:

* Windows: `%LOCALAPPDATA%\Spectr`
* Linux: `~/.local/share/spectr`

MAC addresses are only visible when Nmap has raw-packet privileges on the same
network segment (Linux: run with `sudo` or grant Nmap `cap_net_raw`; Windows:
Npcap installed and an elevated prompt). Without them, devices are tracked by IP
and marked "identity unconfirmed".

## Using the API directly

All routes except `/api/health` and `/api/session` need a session; state-changing
requests also need the `X-CSRF-Token` header. Example with `curl`:

```bash
B=http://127.0.0.1:8765
CSRF=$(curl -s -c jar $B/api/session | python -c "import sys,json;print(json.load(sys.stdin)['csrf_token'])")
H=(-b jar -H "X-CSRF-Token: $CSRF" -H "Content-Type: application/json")

curl -s -b jar $B/api/interfaces                       # 1. see local interfaces + proposals
curl -s "${H[@]}" $B/api/scopes -d '{"cidr":"192.168.10.0/24","confirm_cidr":"192.168.10.0/24","label":"Staff LAN"}'   # 2. approve scope
curl -s "${H[@]}" $B/api/scans/preview -d '{"target":"192.168.10.0/24"}'          # 3. preview: read it!
curl -s "${H[@]}" $B/api/scans -d '{"preview_token":"<token>","confirmed_target":"192.168.10.0/24","operator_label":"Your name"}'  # 4. start
curl -s -b jar $B/api/scans                            # 5. watch status
curl -s "${H[@]}" -X POST $B/api/scans/1/cancel -d '{}'  # stop a running scan
curl -s -b jar $B/api/devices                          # 6. inventory
curl -s -b jar $B/api/devices/1                        # why this device is listed
curl -s -b jar $B/api/audit                            # audit log
```

## Configuration

Environment variables (or a `.env` file in `backend/`), all optional:

| Variable | Default | Meaning |
|---|---|---|
| `SPECTR_DATA_DIR` | per-user dir | Database and logs location |
| `SPECTR_PORT` | `8765` | Local port (host is always 127.0.0.1) |
| `SPECTR_NMAP_PATH` | found on PATH | Nmap binary |
| `SPECTR_MAX_SCAN_ADDRESSES` | `1024` | Largest allowed target (hard cap 65536) |
| `SPECTR_SCAN_TIMEOUT_SECONDS` | `900` | Whole-scan time limit |
| `SPECTR_NMAP_MAX_RATE` | `50` | Packets per second |
| `SPECTR_NMAP_HOST_TIMEOUT_SECONDS` | `20` | Per-host limit |
| `SPECTR_ENABLE_SERVICE_SCAN` | `false` | Allow light TCP checks of top ports |
| `SPECTR_ALLOW_PUBLIC_TARGETS` | `false` | Allow non-RFC1918 targets |
| `SPECTR_MONITOR_MAX_TARGETS` | `256` | Most devices that can be monitored |
| `SPECTR_TOPOLOGY_STALE_AFTER_HOURS` | `72` | Evidence older than this marks a connection stale |

Monitoring interval, retention and integrations are set in the UI.

## Tests

```bash
cd backend
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest
```

Frontend: `cd frontend && npm test` (Vitest, mocked API, blocks non-local requests).

Tests use mocked Nmap output. A guard fixture fails any test that tries to start
an external process or open a non-local network connection.

## Backup and restore

```bash
python -m spectr backup <folder>      # safe while running
python -m spectr verify <file>
python -m spectr restore <file>       # stop SPECTR first
```
See [OPERATIONS.md](docs/OPERATIONS.md) for the full routine. Backups contain
sensitive network details; integration credentials are not included.

## Documents

* [Installation and maintenance](docs/OPERATIONS.md)
* [Security checklist (before each release)](docs/SECURITY_CHECKLIST.md)
* [Test procedure](docs/TEST_PROCEDURE.md)
* [Architecture](docs/ARCHITECTURE.md)
* [Threat model](docs/THREAT_MODEL.md)
* [Dependencies and licences](docs/DEPENDENCIES.md)
* Phase reviews: [1](docs/PHASE1_CHECKLIST.md) · [2](docs/PHASE2_CHECKLIST.md) · [3](docs/PHASE3_CHECKLIST.md) · [4](docs/PHASE4_CHECKLIST.md) · [5](docs/PHASE5_CHECKLIST.md)
