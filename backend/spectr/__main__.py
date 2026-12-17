"""SPECTR command line.

  python -m spectr                 start the local web app (127.0.0.1 only)
  python -m spectr backup [DEST]   consistent copy of the database
  python -m spectr restore FILE    replace the database (SPECTR must be stopped)
  python -m spectr verify FILE     check a backup file
  python -m spectr --version
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from spectr import __version__
from spectr.config import get_settings


def _db_path(settings) -> Path:
    url = settings.resolved_database_url
    if not url.startswith("sqlite:///"):
        raise SystemExit("Backup and restore support the default SQLite database only.")
    return Path(url.removeprefix("sqlite:///"))


def serve(settings) -> int:
    if not settings.host_is_loopback():
        print(
            f"Refusing to bind to {settings.host!r}. This version only listens on the local machine "
            "(127.0.0.1). Remote access requires authentication that is not implemented yet.",
            file=sys.stderr,
        )
        return 2

    import uvicorn

    from spectr.api.app import create_app

    uvicorn.run(
        create_app(settings),
        host=settings.host,
        port=settings.port,
        log_config=None,  # SPECTR configures its own redacting logs
        server_header=False,
        proxy_headers=False,
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m spectr", description="SPECTR local network inventory")
    parser.add_argument("--version", action="version", version=f"SPECTR {__version__}")
    sub = parser.add_subparsers(dest="cmd")
    b = sub.add_parser("backup", help="write a consistent copy of the database")
    b.add_argument("dest", nargs="?", default=".", help="file or folder (default: current folder)")
    r = sub.add_parser("restore", help="replace the database with a backup (stop SPECTR first)")
    r.add_argument("file")
    r.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    v = sub.add_parser("verify", help="check a backup file")
    v.add_argument("file")
    args = parser.parse_args(argv)
    settings = get_settings()

    if args.cmd is None:
        return serve(settings)

    from spectr.maintenance.backup import BackupError, backup, restore, verify

    try:
        if args.cmd == "backup":
            out = backup(_db_path(settings), Path(args.dest))
            print(f"Backup written to {out}")
            print("It contains sensitive network details. Store it securely. Integration credentials are not included.")
        elif args.cmd == "verify":
            info = verify(Path(args.file))
            print(f"OK: SPECTR database, schema {info['schema_version']}, {info['devices']} device(s).")
        elif args.cmd == "restore":
            if not args.yes:
                answer = input(f"Replace the current database with {args.file}? Type RESTORE to continue: ")
                if answer.strip() != "RESTORE":
                    print("Cancelled.")
                    return 1
            info, previous = restore(Path(args.file), _db_path(settings), host=settings.host, port=settings.port)
            print(f"Restored ({info['devices']} device(s)).")
            if previous:
                print(f"The previous database was kept as {previous}")
    except BackupError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
