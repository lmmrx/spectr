"""Local web security: sessions, CSRF, Origin checks, rate limits, headers."""

from __future__ import annotations

import hmac
import re
import secrets
import threading
import time
from collections import deque

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

SESSION_COOKIE = "spectr_session"
CSRF_COOKIE = "spectr_csrf"
CSRF_HEADER = "x-csrf-token"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "X-Permitted-Cross-Domain-Policies": "none",
}


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str):
        self.status = status
        self.code = code
        self.message = message


def error_response(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message}}, status_code=status)


class SessionStore:
    """In-memory sessions. Restarting SPECTR logs everyone out."""

    def __init__(self, ttl_seconds: int, max_sessions: int = 100):
        self._ttl = ttl_seconds
        self._max = max_sessions
        self._sessions: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()

    def create(self) -> tuple[str, str]:
        sid, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        now = time.time()
        with self._lock:
            self._sessions = {k: v for k, v in self._sessions.items() if v[1] > now}
            while len(self._sessions) >= self._max:
                self._sessions.pop(next(iter(self._sessions)))
            self._sessions[sid] = (csrf, now + self._ttl)
        return sid, csrf

    def csrf_for(self, sid: str | None) -> str | None:
        if not sid:
            return None
        with self._lock:
            entry = self._sessions.get(sid)
            if entry is None:
                return None
            if entry[1] <= time.time():
                del self._sessions[sid]
                return None
            return entry[0]


class RateLimiter:
    def __init__(self, per_minute: int):
        self._limit = per_minute
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._hits.setdefault(key, deque())
            while q and q[0] < now - 60:
                q.popleft()
            if len(q) >= self._limit:
                return False
            q.append(now)
            if len(self._hits) > 1000:
                self._hits = {k: v for k, v in self._hits.items() if v}
            return True


def require_session(request: Request) -> str:
    """Dependency for all protected routes; also enforces CSRF on mutations."""
    store: SessionStore = request.app.state.sessions
    sid = request.cookies.get(SESSION_COOKIE)
    expected_csrf = store.csrf_for(sid)
    if expected_csrf is None:
        raise ApiError(401, "no_session", "No valid session. Reload the application.")
    if request.method not in SAFE_METHODS:
        sent = request.headers.get(CSRF_HEADER, "")
        if not sent or not hmac.compare_digest(sent, expected_csrf):
            raise ApiError(403, "csrf_failed", "Missing or invalid CSRF token.")
    return sid  # type: ignore[return-value]


# Building layouts may be up to 512 KB (checked again, compacted, in the route);
# allow room for whitespace in an imported layout.json. Every other route keeps max_body.
LAYOUT_PATH = re.compile(r"/api/sites/buildings/\d+/layout")
LAYOUT_MAX_BODY = 1024 * 1024


class GuardMiddleware(BaseHTTPMiddleware):
    """Origin allow-list, body-size limit, mutation rate limit, security headers."""

    def __init__(self, app, allowed_origins: list[str], max_body: int, limiter: RateLimiter):
        super().__init__(app)
        self._origins = set(allowed_origins)
        self._max_body = max_body
        self._limiter = limiter

    async def dispatch(self, request: Request, call_next):
        origin = request.headers.get("origin")
        if origin is not None and origin not in self._origins:
            return self._secure(error_response(403, "origin_rejected", "Request origin is not allowed."))

        if request.method not in SAFE_METHODS:
            if request.headers.get("transfer-encoding", "").lower() == "chunked":
                return self._secure(error_response(411, "length_required", "Content-Length is required."))
            try:
                length = int(request.headers.get("content-length", "0"))
            except ValueError:
                return self._secure(error_response(400, "bad_length", "Invalid Content-Length."))
            limit = LAYOUT_MAX_BODY if LAYOUT_PATH.fullmatch(request.url.path) else self._max_body
            if length > limit:
                return self._secure(error_response(413, "too_large", "Request body is too large."))
            client = request.client.host if request.client else "unknown"
            if not self._limiter.allow(client):
                return self._secure(error_response(429, "rate_limited", "Too many requests. Slow down."))

        response = await call_next(request)
        return self._secure(response, api=request.url.path.startswith("/api"))

    @staticmethod
    def _secure(response, api: bool = True):
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        if api:
            response.headers["Cache-Control"] = "no-store"
        return response
