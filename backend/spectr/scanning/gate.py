"""Only one network-probing activity at a time (a scan or a monitoring check)."""

from __future__ import annotations

import threading


class ActivityGate:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._holder: str | None = None

    def try_acquire(self, holder: str) -> bool:
        with self._lock:
            if self._holder is not None:
                return False
            self._holder = holder
            return True

    def release(self, holder: str) -> None:
        with self._lock:
            if self._holder == holder:
                self._holder = None

    @property
    def holder(self) -> str | None:
        return self._holder
