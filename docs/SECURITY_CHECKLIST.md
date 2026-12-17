# Release Security Checklist

Complete before each release, and before the first deployment at the hotel. Tick
each item and keep this file with the release notes.

## Authorization and scope
- [ ] Written permission from the hotel network owner names each subnet to be scanned, and the time windows.
- [ ] Guest Wi-Fi networks are **not** approved unless that permission explicitly includes them.
- [ ] Every approved scope in **Approved scopes** matches the permission document. Its label or notes reference that document.
- [ ] No scope is larger than needed (default limit: 1024 addresses).
- [ ] Operators know that **Discover devices** scans whatever network the computer is connected to, without asking. At the hotel, connect the SPECTR computer only to networks you may scan (never guest Wi-Fi). Review `scope.auto_local` entries in the audit log.
- [ ] `SPECTR_ALLOW_PUBLIC_TARGETS` is not set.
- [ ] `SPECTR_ENABLE_SERVICE_SCAN` is only set if port checks were explicitly authorized.

## Local exposure
- [ ] SPECTR starts with `Listening on 127.0.0.1 (this computer only)` (Security & audit page).
- [ ] From another machine, `http://<spectr-host>:8765` does **not** respond.
- [ ] No reverse proxy, port forward or Docker port mapping exposes 8765.
- [ ] Docker (if used): `network_mode: host`, `SPECTR_HOST=127.0.0.1`, no `ports:` section.
- [ ] The operator account on the SPECTR computer has a strong password, screen lock, and full-disk encryption (BitLocker/LUKS).

## Safe defaults still in place
- [ ] No scan starts at startup (check the scan list after a restart).
- [ ] Monitoring shows "Paused automatically when SPECTR started" after a restart, if it was on.
- [ ] Integrations are disabled until tested and confirmed read-only.
- [ ] `/docs` returns 404. A request with a foreign `Origin` returns 403. A foreign `Host` returns 400.

## Credentials
- [ ] Each integration uses a dedicated, **read-only** account or API key, used only by SPECTR.
- [ ] `<data_dir>/secrets/integrations.json` is not inside any Git repository or synced folder.
- [ ] Windows: the integration list shows `windows-dpapi` protection. Linux/macOS: the file mode is `600` and the folder mode is `700`.
- [ ] `grep -ri "<the api key>" <data_dir>/logs` finds nothing.
- [ ] Controller certificates verify. A private CA file is used if needed; verification is never bypassed.
- [ ] Credentials are rotated on staff changes. Old ones are removed with **Remove credentials** and revoked on the controller.

## Data protection
- [ ] Retention values match the hotel's privacy policy. The device age-out (default 90 days) suits guest data.
- [ ] Exports and backups are stored encrypted and deleted when no longer needed.
- [ ] No inventory data is attached to bug reports or support tickets.

## Supply chain
- [ ] `pip-audit -r requirements.txt -r requirements-optional.txt` reports no known vulnerabilities.
- [ ] `npm audit` (in `frontend/`) reports 0 vulnerabilities.
- [ ] Dependencies are installed from the pinned files (`pip install -r`, `npm ci`), not upgraded ad hoc.
- [ ] Nmap was installed from the OS package manager or nmap.org; on Windows, the Npcap licence terms were reviewed.

## Tests
- [ ] `python -m pytest` in `backend/` passes.
- [ ] `npm test` and `npm run build` in `frontend/` pass.
- [ ] The manual steps in `TEST_PROCEDURE.md` were completed on the deployment machine.
