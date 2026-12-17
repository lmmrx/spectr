"""Database backup and restore.

* Backup uses SQLite's online backup API, so it is consistent even while SPECTR runs.
* Restore must run while SPECTR is stopped. It checks the file is a SPECTR database
  that passes ``PRAGMA integrity_check``, keeps a copy of the current database,
  then replaces it. Migrations run at the next start.
* Integration credentials are **not** in the database and are not included.
"""

from __future__ import annotations

import os
import shutil
import socket
import sqlite3
import sys
from datetime import datetime, UTC
from pathlib import Path

REQUIRED_TABLES = {"devices", "scan_jobs", "subnets", "audit_events", "alembic_version"}


class BackupError(RuntimeError):
    pass


def _restrict(path: Path) -> None:
    if sys.platform != "win32":
        os.chmod(path, 0o600)


def backup(db_path: Path, dest: Path) -> Path:
    if not db_path.exists():
        raise BackupError(f"No database found at {db_path}.")
    if dest.is_dir():
        dest = dest / f"spectr-backup-{datetime.now(UTC):%Y%m%d-%H%M%S}.db"
    if dest.exists():
        raise BackupError(f"{dest} already exists; choose a new file name.")
    dest.parent.mkdir(parents=True, exist_ok=True)
    src = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True)
    try:
        out = sqlite3.connect(dest)
        try:
            src.backup(out)
        finally:
            out.close()
    finally:
        src.close()
    _restrict(dest)
    verify(dest)
    return dest


def verify(path: Path) -> dict:
    if not path.is_file():
        raise BackupError(f"{path} is not a file.")
    with open(path, "rb") as f:
        if f.read(16) != b"SQLite format 3\x00":
            raise BackupError("The file is not an SQLite database.")
    con = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    try:
        if con.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise BackupError("The database failed its integrity check.")
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        missing = REQUIRED_TABLES - tables
        if missing:
            raise BackupError("This is not a SPECTR database (missing: " + ", ".join(sorted(missing)) + ").")
        version = con.execute("SELECT version_num FROM alembic_version").fetchone()
        devices = con.execute("SELECT count(*) FROM devices").fetchone()[0]
        return {"schema_version": version[0] if version else None, "devices": devices}
    finally:
        con.close()


def server_running(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.5):
            return True
    except OSError:
        return False


def restore(src: Path, db_path: Path, *, host: str, port: int) -> tuple[dict, Path | None]:
    if server_running(host, port):
        raise BackupError(f"SPECTR appears to be running on {host}:{port}. Stop it before restoring.")
    info = verify(src)
    previous = None
    if db_path.exists():
        previous = db_path.with_name(f"spectr.before-restore-{datetime.now(UTC):%Y%m%d-%H%M%S}.db")
        shutil.copy2(db_path, previous)
        _restrict(previous)
    for suffix in ("-wal", "-shm"):
        side = db_path.with_name(db_path.name + suffix)
        if side.exists():
            side.unlink()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, db_path)
    _restrict(db_path)
    return info, previous
