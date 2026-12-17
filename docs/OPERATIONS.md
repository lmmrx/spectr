# Installation and Maintenance Guide

Everything here is free and works offline after installation. Internet access is
needed only to install or update packages, to run dependency audits, and for the
optional Meraki cloud integration.

## Choosing a host

A small dedicated Linux machine (a spare laptop, mini-PC or Raspberry Pi 4/5 with
Debian or Ubuntu) on the staff or management network is recommended:
- libpcap on Linux is BSD-licensed; Npcap on Windows has use limits (see DEPENDENCIES.md)
- Nmap gets raw-socket access cleanly (MAC and vendor discovery on the local segment)

Windows 10/11 works too: install Nmap from nmap.org, which includes Npcap.

## Install

```bash
# Debian/Ubuntu
sudo apt install python3 python3-venv nmap nodejs npm
git clone <your copy of spectr> && cd spectr      # or copy the folder

cd backend
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pip install -r requirements-optional.txt   # only for the SNMP integration

cd ../frontend
npm ci
npm run build
```

Windows: use `python -m venv .venv` and `.venv\Scripts\pip ...`. Node.js 20+ is
needed only to build the UI; it is not used at runtime.

### MAC and vendor discovery (optional)

Linux: allow Nmap raw sockets without running SPECTR as root:
```bash
sudo setcap cap_net_raw,cap_net_admin+eip "$(command -v nmap)"
export NMAP_PRIVILEGED=1
```
Windows: Npcap installed, and SPECTR started from an elevated prompt.

Without this, discovery still works, but devices are tracked by IP only.

## Run

```bash
cd backend
.venv/bin/python -m spectr
```
Then open http://127.0.0.1:8765 on the same computer.

To start it automatically on Linux, create a systemd unit running as a normal user:
```ini
# /etc/systemd/system/spectr.service
[Unit]
Description=SPECTR (local-only network inventory)
After=network-online.target

[Service]
User=spectr
WorkingDirectory=/opt/spectr/backend
Environment=NMAP_PRIVILEGED=1
ExecStart=/opt/spectr/backend/.venv/bin/python -m spectr
Restart=on-failure
NoNewPrivileges=false
ProtectSystem=strict
ReadWritePaths=/home/spectr/.local/share/spectr
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```
(`NoNewPrivileges` must stay false if Nmap uses file capabilities.) Starting
automatically does **not** start scans or monitoring.

### Docker (optional, Linux)

`docker compose up -d --build` from the project root. It uses host networking,
so Nmap can reach the LAN, and SPECTR still listens on 127.0.0.1 only. The image
build has not been tested yet. For reproducible builds, pin base images by digest.

## Where things are

| What | Windows | Linux |
|---|---|---|
| Database | `%LOCALAPPDATA%\Spectr\spectr.db` | `~/.local/share/spectr/spectr.db` |
| Logs (rotating, 5 × 5 MB) | `...\Spectr\logs\` | `.../spectr/logs/` |
| Integration credentials | `...\Spectr\secrets\integrations.json` (DPAPI) | `.../spectr/secrets/integrations.json` (0600) |

Override the location with `SPECTR_DATA_DIR`.

## Backup and restore

```bash
python -m spectr backup /path/to/backups/      # consistent copy, safe while running
python -m spectr verify /path/to/backups/spectr-backup-YYYYMMDD-HHMMSS.db
# restore: stop SPECTR first
python -m spectr restore /path/to/backups/spectr-backup-....db
```
- Backups contain sensitive network details. Store them encrypted, with
  restricted access.
- Backups do **not** include integration credentials. After restoring on another
  machine, enter the credentials again (DPAPI-protected secrets only decrypt for
  the same Windows user on the same machine).
- Restore keeps the previous database as `spectr.before-restore-<time>.db`.
- Suggested routine: a weekly backup, kept for 4 weeks, plus one before every update.

## Updating

1. `python -m spectr backup <folder>`
2. Stop SPECTR.
3. Replace the code; then `pip install -r requirements.txt`, `npm ci`, `npm run build`.
4. Start SPECTR. Database migrations run automatically.
5. Run the automated tests and the checklist in `SECURITY_CHECKLIST.md`.

## Dependency audits (monthly, and before each update)

```bash
cd backend && .venv/bin/python -m pip_audit -r requirements.txt -r requirements-optional.txt
cd frontend && npm audit
```

## Retention and deletion

Configure retention on **Data & privacy**. It runs at startup and every 24 hours.
Single devices can be deleted from their page, and all inventory can be erased
(scopes, settings and the audit log are kept). To remove everything, stop SPECTR
and delete the data directory.

## Credential rotation

On the controller, create the new read-only key or user. In SPECTR, use
**Replace credentials…**, then **Test connection**, then **Enable…**. Then revoke
the old key on the controller.

## Uninstall

Stop SPECTR, delete the project folder and the data directory. On Windows,
optionally uninstall Nmap/Npcap; on Linux, `sudo apt remove nmap`.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| "Nmap not found" | Not installed or not on PATH; set `SPECTR_NMAP_PATH`. |
| All devices "IP only" | No raw-socket privileges, or the range is routed (not on the local segment). |
| Scan refused "not inside any approved scope" | Approve the exact range first; wider targets are never accepted. |
| Integration test "TLS certificate could not be verified" | The controller uses a private CA: add its .pem as the CA file. |
| Page says "No valid session" | The backend restarted; reload the page. |
| Monitoring stopped after restart | By design. Resume it on the Monitoring page. |
