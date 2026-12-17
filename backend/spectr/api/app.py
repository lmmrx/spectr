"""FastAPI application factory."""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from spectr import __version__
from spectr.config import Settings, get_settings
from spectr.db.session import make_engine, make_session_factory, run_migrations, secure_data_dir
from spectr.discovery.nmap_runner import NmapExecutor, SubprocessNmapExecutor, find_nmap
from spectr.logging_setup import configure_logging
from spectr.integrations.secrets import SecretStore
from spectr.inventory.service import reclassify_all
from spectr.integrations.service import IntegrationService
from spectr.monitoring.service import BackgroundWorker, MonitorService
from spectr.scanning.gate import ActivityGate
from spectr.scanning.manager import ScanManager
from spectr.scope.service import PreviewSigner, ScopeError

from . import (
    routes_data,
    routes_integrations,
    routes_inventory,
    routes_monitoring,
    routes_scans,
    routes_scopes,
    routes_sites,
    routes_system,
    routes_topology,
)
from .security import ApiError, GuardMiddleware, RateLimiter, SessionStore, error_response

log = logging.getLogger(__name__)

FRONTEND_DIST = Path(__file__).resolve().parents[3] / "frontend" / "dist"

_SCOPE_STATUS = {"not_found": 404, "already_approved": 409, "already_revoked": 409}


def create_app(
    settings: Settings | None = None,
    executor_factory: Callable[[], NmapExecutor | None] | None = None,
    configure_logs: bool = True,
    start_worker: bool = True,
    integration_transport=None,
    snmp_client_factory=None,
) -> FastAPI:
    settings = settings or get_settings()

    if executor_factory is None:

        def executor_factory() -> NmapExecutor | None:
            path = find_nmap(settings)
            return SubprocessNmapExecutor(path) if path else None

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        secure_data_dir(settings.data_dir)
        if configure_logs:
            configure_logging(settings.log_dir, settings.log_level)
        run_migrations(settings.resolved_database_url)
        secure_data_dir(settings.data_dir)  # tighten permissions on a newly created DB file
        recovered = app.state.scan_manager.recover_interrupted()
        if recovered:
            log.warning("marked %d unfinished scan(s) as interrupted", recovered)
        app.state.monitor.pause_on_startup()
        with app.state.session_factory() as s:  # apply improved type rules to existing devices
            changed = reclassify_all(s)
            s.commit()
        if changed:
            log.info("updated the device type of %d device(s)", changed)
        if start_worker:
            app.state.worker.start()
        log.info("SPECTR %s ready on %s:%s (no scans run automatically)", __version__, settings.host, settings.port)
        try:
            yield
        finally:
            app.state.worker.stop()
            app.state.scan_manager.shutdown()
            app.state.engine.dispose()

    # Interactive docs load assets from a CDN, which breaks offline use; keep them off.
    app = FastAPI(title="SPECTR", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None)

    engine = make_engine(settings.resolved_database_url)
    session_factory = make_session_factory(engine)
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.sessions = SessionStore(settings.session_ttl_seconds)
    app.state.preview_signer = PreviewSigner(settings.preview_ttl_seconds)
    gate = ActivityGate()
    app.state.gate = gate
    app.state.scan_manager = ScanManager(session_factory, settings, executor_factory, gate)
    app.state.monitor = MonitorService(session_factory, settings, executor_factory, gate)
    app.state.worker = BackgroundWorker(session_factory, app.state.monitor)
    app.state.integrations = IntegrationService(
        session_factory, SecretStore(settings.data_dir), gate,
        transport=integration_transport, snmp_client_factory=snmp_client_factory,
    )

    # Middleware: last added runs first. Order: TrustedHost -> CORS -> Guard -> app.
    app.add_middleware(
        GuardMiddleware,
        allowed_origins=settings.allowed_origins,
        max_body=settings.max_request_bytes,
        limiter=RateLimiter(settings.mutation_rate_per_minute),
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "X-CSRF-Token"],
    )
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts)

    @app.exception_handler(ApiError)
    async def _api_error(_: Request, exc: ApiError):
        return error_response(exc.status, exc.code, exc.message)

    @app.exception_handler(ScopeError)
    async def _scope_error(_: Request, exc: ScopeError):
        return error_response(_SCOPE_STATUS.get(exc.code, 400), exc.code, exc.message)

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError):
        fields = [".".join(str(p) for p in e.get("loc", [])[1:]) or "body" for e in exc.errors()]
        return error_response(422, "validation_error", "Invalid request: " + ", ".join(sorted(set(fields)))[:300])

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException):
        return error_response(exc.status_code, "http_error", str(exc.detail)[:200])

    @app.exception_handler(Exception)
    async def _unhandled(_: Request, exc: Exception):
        error_id = uuid.uuid4().hex[:12]
        log.exception("unhandled error %s", error_id)
        return error_response(500, "internal_error", f"Internal error. Reference {error_id} in the local log.")

    for r in (
        routes_system.public,
        routes_system.protected,
        routes_scopes.router,
        routes_scans.router,
        routes_inventory.router,
        routes_topology.router,
        routes_monitoring.router,
        routes_data.router,
        routes_integrations.router,
        routes_sites.router,
    ):
        app.include_router(r)

    if FRONTEND_DIST.is_dir():
        app.mount("/", StaticFiles(directory=FRONTEND_DIST, html=True), name="frontend")

    return app
