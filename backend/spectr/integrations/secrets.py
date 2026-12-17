"""Integration credentials, kept apart from the inventory database.

* Stored in ``<data_dir>/secrets/integrations.json``: outside the repository and
  outside ``spectr.db``.
* On Windows each value is encrypted with DPAPI (CryptProtectData, current user
  scope), so the file is useless to other accounts or if copied elsewhere.
* Elsewhere the file is written with 0600 permissions in a 0700 directory. Use
  full-disk encryption for protection at rest.
* Values are never returned by the API or written to logs; only "is a credential
  set, and when was it last changed" is exposed.
"""

from __future__ import annotations

import base64
import json
import os
import sys
import threading
from datetime import datetime, UTC
from pathlib import Path

_lock = threading.Lock()


class SecretStoreError(RuntimeError):
    pass


# ---------------------------------------------------------------- DPAPI (Windows)

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    class _Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    _crypt32 = ctypes.windll.crypt32
    _kernel32 = ctypes.windll.kernel32
    _ENTROPY = b"spectr-integration-secrets-v1"

    def _blob(data: bytes) -> _Blob:
        buf = ctypes.create_string_buffer(data, len(data))
        return _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))

    def _protect(data: bytes) -> bytes:
        out = _Blob()
        ent = _blob(_ENTROPY)
        if not _crypt32.CryptProtectData(ctypes.byref(_blob(data)), None, ctypes.byref(ent), None, None, 0x01, ctypes.byref(out)):
            raise SecretStoreError("Windows DPAPI encryption failed.")
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            _kernel32.LocalFree(out.pbData)

    def _unprotect(data: bytes) -> bytes:
        out = _Blob()
        ent = _blob(_ENTROPY)
        if not _crypt32.CryptUnprotectData(ctypes.byref(_blob(data)), None, ctypes.byref(ent), None, None, 0x01, ctypes.byref(out)):
            raise SecretStoreError("Stored credentials could not be decrypted by this Windows account.")
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            _kernel32.LocalFree(out.pbData)

    PROTECTION = "windows-dpapi"
else:  # pragma: no cover - exercised on POSIX only

    def _protect(data: bytes) -> bytes:
        return data

    def _unprotect(data: bytes) -> bytes:
        return data

    PROTECTION = "file-permissions-0600"


class SecretStore:
    def __init__(self, data_dir: Path):
        self._dir = data_dir / "secrets"
        self._file = self._dir / "integrations.json"

    # -- file handling
    def _read(self) -> dict:
        if not self._file.exists():
            return {}
        try:
            return json.loads(self._file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise SecretStoreError("The credentials file is unreadable.") from e

    def _write(self, data: dict) -> None:
        self._dir.mkdir(parents=True, exist_ok=True)
        if sys.platform != "win32":
            os.chmod(self._dir, 0o700)
        tmp = self._file.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.replace(tmp, self._file)
        if sys.platform != "win32":
            os.chmod(self._file, 0o600)

    # -- public API
    def set(self, integration_id: str, values: dict[str, str]) -> None:
        clean = {k: v for k, v in values.items() if isinstance(v, str) and v != ""}
        if not clean:
            raise SecretStoreError("No credential values provided.")
        blob = base64.b64encode(_protect(json.dumps(clean).encode())).decode()
        with _lock:
            data = self._read()
            data[integration_id] = {
                "protection": PROTECTION,
                "value": blob,
                "updated_at": datetime.now(UTC).isoformat(),
                "fields": sorted(clean),
            }
            self._write(data)

    def get(self, integration_id: str) -> dict[str, str] | None:
        with _lock:
            entry = self._read().get(integration_id)
        if not entry:
            return None
        if entry.get("protection") != PROTECTION:
            raise SecretStoreError("Credentials were stored on a different system. Enter them again.")
        return json.loads(_unprotect(base64.b64decode(entry["value"])).decode())

    def info(self, integration_id: str) -> dict:
        """Metadata only: never the values."""
        with _lock:
            entry = self._read().get(integration_id)
        if not entry:
            return {"credential_set": False, "credential_updated_at": None, "credential_fields": [], "protection": PROTECTION}
        return {
            "credential_set": True,
            "credential_updated_at": entry.get("updated_at"),
            "credential_fields": entry.get("fields", []),
            "protection": entry.get("protection"),
        }

    def delete(self, integration_id: str) -> bool:
        with _lock:
            data = self._read()
            existed = data.pop(integration_id, None) is not None
            if existed:
                self._write(data)
        return existed
