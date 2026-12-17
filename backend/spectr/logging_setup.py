"""Logging with rotation and secret redaction."""

from __future__ import annotations

import logging
import logging.handlers
import re
from pathlib import Path

REDACTED = "[REDACTED]"

# key=value / key: value / "key": "value" pairs whose value must never be logged.
_SECRET_KEYS = (
    r"password|passwd|pwd|secret|token|api[_-]?key|apikey|authorization|"
    r"community|x-cisco-meraki-api-key|csrf[_-]?token|session|cookie|private[_-]?key"
)
_KV_PATTERN = re.compile(
    rf"""(?ix)
    (?P<key>["']?(?:{_SECRET_KEYS})["']?)
    (?P<sep>\s*[:=]\s*)
    (?P<val>"[^"]*"|'[^']*'|[^\s,;}}&]+)
    """
)
_BEARER_PATTERN = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+")
_SECRET_KEY_NAME = re.compile(rf"(?i)^(?:{_SECRET_KEYS})$")


def redact(text: str) -> str:
    """Remove secret values from a free-form string."""
    if not text:
        return text
    text = _BEARER_PATTERN.sub(lambda m: f"{m.group(1)} {REDACTED}", text)
    return _KV_PATTERN.sub(lambda m: f"{m.group('key')}{m.group('sep')}{REDACTED}", text)


def redact_mapping(data: object) -> object:
    """Recursively redact values of secret-looking keys in dicts/lists."""
    if isinstance(data, dict):
        out = {}
        for k, v in data.items():
            if isinstance(k, str) and _SECRET_KEY_NAME.match(k):
                out[k] = REDACTED
            else:
                out[k] = redact_mapping(v)
        return out
    if isinstance(data, list):
        return [redact_mapping(v) for v in data]
    if isinstance(data, str):
        return redact(data)
    return data


class RedactingFilter(logging.Filter):
    """Redacts the fully formatted message so arguments are covered too."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # malformed format args; keep the raw template
            message = str(record.msg)
        record.msg = redact(message)
        record.args = None
        return True


def configure_logging(log_dir: Path, level: str = "INFO") -> None:
    log_dir.mkdir(parents=True, exist_ok=True)
    root = logging.getLogger()
    root.setLevel(level.upper())
    for h in list(root.handlers):
        if getattr(h, "_spectr", False):
            root.removeHandler(h)

    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    file_handler = logging.handlers.RotatingFileHandler(
        log_dir / "spectr.log", maxBytes=5 * 1024 * 1024, backupCount=5, encoding="utf-8"
    )
    console = logging.StreamHandler()
    for h in (file_handler, console):
        h.setFormatter(fmt)
        h.addFilter(RedactingFilter())
        h._spectr = True  # type: ignore[attr-defined]
        root.addHandler(h)
