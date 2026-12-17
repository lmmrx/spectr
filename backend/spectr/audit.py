"""Administrative audit events."""

from __future__ import annotations

import getpass
import logging

from sqlalchemy.orm import Session

from spectr.db.models import AuditEvent
from spectr.discovery.sanitize import clean_text
from spectr.logging_setup import redact_mapping

log = logging.getLogger("spectr.audit")


def os_user() -> str:
    try:
        return clean_text(getpass.getuser(), 100) or "unknown"
    except Exception:
        return "unknown"


def actor_name(label: str | None) -> str:
    """OS account running SPECTR, plus an optional operator-supplied label."""
    user = os_user()
    label = clean_text(label, 80)
    return f"{user} ({label})" if label else user


def record(
    session: Session, actor: str, action: str, outcome: str, target: str | None = None, details: dict | None = None
) -> AuditEvent:
    safe = redact_mapping(details or {})
    event = AuditEvent(actor=actor[:200], action=action[:64], outcome=outcome, target=(target or "")[:200] or None, details=safe)
    session.add(event)
    log.info("audit action=%s outcome=%s target=%s actor=%s", action, outcome, target, actor)
    return event
