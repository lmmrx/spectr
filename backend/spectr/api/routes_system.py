from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter, Depends, Request, Response

from spectr import __version__
from spectr.config import Settings
from spectr.discovery.interfaces import detect_interfaces
from spectr.discovery.nmap_runner import find_nmap, nmap_version

from spectr import settings_store

from .deps import get_db, get_settings_dep
from .security import CSRF_COOKIE, SESSION_COOKIE, require_session

public = APIRouter(prefix="/api")
protected = APIRouter(prefix="/api", dependencies=[Depends(require_session)])


@public.get("/health")
def health() -> dict:
    return {"status": "ok"}


@public.get("/session")
def bootstrap_session(request: Request, response: Response) -> dict:
    """Issue a session cookie and CSRF token.

    Only same-origin pages can read the CSRF token, and SameSite=Strict keeps
    other sites from sending the cookie.
    """
    sid, csrf = request.app.state.sessions.create()
    ttl = request.app.state.settings.session_ttl_seconds
    response.set_cookie(SESSION_COOKIE, sid, max_age=ttl, httponly=True, samesite="strict", path="/")
    response.set_cookie(CSRF_COOKIE, csrf, max_age=ttl, httponly=False, samesite="strict", path="/")
    return {"csrf_token": csrf}


@protected.get("/system/status")
def system_status(request: Request, settings: Settings = Depends(get_settings_dep), db=Depends(get_db)) -> dict:
    path = find_nmap(settings)
    version = nmap_version(path) if path else None
    return {
        "version": __version__,
        "bind_host": settings.host,
        "remote_access": False,
        "scheduled_scanning": False,
        "monitoring_enabled": settings_store.monitoring(db).enabled,
        "activity": request.app.state.gate.holder,
        "nmap": {"found": bool(path), "version": version},
        "limits": {
            "max_scan_addresses": settings.max_scan_addresses,
            "scan_timeout_seconds": settings.scan_timeout_seconds,
            "nmap_max_rate": settings.nmap_max_rate,
            "nmap_host_timeout_seconds": settings.nmap_host_timeout_seconds,
            "allow_public_targets": settings.allow_public_targets,
            "service_scan_enabled": settings.enable_service_scan,
        },
        "active_scan_id": request.app.state.scan_manager.current_job_id,
        "visibility_notice": (
            "SPECTR only reports devices that answered its probes on approved ranges. "
            "Client isolation, firewalls, VLANs and sleeping devices hide hosts, so the "
            "inventory is never a complete list of the hotel network."
        ),
    }


@protected.get("/interfaces")
def interfaces(settings: Settings = Depends(get_settings_dep)) -> list[dict]:
    return [asdict(i) for i in detect_interfaces(settings.max_scan_addresses)]
