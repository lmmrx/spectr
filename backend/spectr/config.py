"""Application settings with safe defaults.

All values can be overridden with environment variables prefixed ``SPECTR_``
(for example ``SPECTR_PORT=9000``) or a ``.env`` file in the working directory.
"""

from __future__ import annotations

import ipaddress
import os
import sys
from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Absolute ceiling regardless of configuration: never scan more than a /16.
HARD_MAX_SCAN_ADDRESSES = 65536


def default_data_dir() -> Path:
    """Per-user data directory (database, logs). Not inside the repository."""
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "Spectr"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Spectr"
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "spectr"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SPECTR_", env_file=".env", extra="ignore")

    data_dir: Path = Field(default_factory=default_data_dir)
    database_url: str | None = None  # defaults to sqlite file in data_dir

    host: str = "127.0.0.1"
    port: int = 8765
    allowed_hosts: list[str] = ["127.0.0.1", "localhost"]
    allowed_origins: list[str] = [
        "http://127.0.0.1:8765",
        "http://localhost:8765",
        "http://127.0.0.1:5173",  # Vite dev server
        "http://localhost:5173",
    ]

    # Scan limits
    nmap_path: str | None = None  # found on PATH when not set
    max_scan_addresses: int = 1024  # a /22
    allow_public_targets: bool = False
    scan_timeout_seconds: int = 900
    nmap_host_timeout_seconds: int = 20
    nmap_max_rate: int = 50  # packets per second
    nmap_max_retries: int = 1
    max_output_bytes: int = 20 * 1024 * 1024
    enable_service_scan: bool = False
    service_scan_top_ports: int = 20
    preview_ttl_seconds: int = 300

    # API protection
    session_ttl_seconds: int = 12 * 3600
    max_request_bytes: int = 64 * 1024
    mutation_rate_per_minute: int = 30

    # Monitoring hard limits (the interval and threshold are set in the UI).
    monitor_max_targets: int = 256
    monitor_cycle_timeout_seconds: int = 180
    monitor_host_timeout_seconds: int = 10

    # Topology: evidence older than this marks an edge stale.
    topology_stale_after_hours: int = 72

    log_level: str = "INFO"

    @field_validator("max_scan_addresses")
    @classmethod
    def _cap_scan_size(cls, v: int) -> int:
        if v < 1:
            raise ValueError("max_scan_addresses must be positive")
        return min(v, HARD_MAX_SCAN_ADDRESSES)

    @field_validator("service_scan_top_ports")
    @classmethod
    def _cap_ports(cls, v: int) -> int:
        return max(1, min(v, 100))

    @property
    def resolved_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        return f"sqlite:///{(self.data_dir / 'spectr.db').as_posix()}"

    @property
    def log_dir(self) -> Path:
        return self.data_dir / "logs"

    def host_is_loopback(self) -> bool:
        if self.host == "localhost":
            return True
        try:
            return ipaddress.ip_address(self.host).is_loopback
        except ValueError:
            return False


@lru_cache
def get_settings() -> Settings:
    return Settings()
