"""Emulates Nmap process behaviour for runner tests. Sends no network traffic."""

import sys
import time
from pathlib import Path

mode = sys.argv[1]
if mode == "ok":
    sys.stdout.buffer.write((Path(__file__).parent / "discovery_ok.xml").read_bytes())
elif mode == "sleep":
    sys.stdout.write("<?xml version='1.0'?><nmaprun>")
    sys.stdout.flush()
    time.sleep(60)
elif mode == "flood":
    chunk = b"<!-- " + b"x" * 65536 + b" -->"
    for _ in range(200):
        sys.stdout.buffer.write(chunk)
    time.sleep(60)
elif mode == "fail":
    sys.stderr.write("Failed to resolve target\n")
    sys.exit(1)
