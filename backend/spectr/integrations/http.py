"""Read-only HTTPS client for controller APIs.

* GET only: there is no method here that can change anything on a controller.
* HTTPS only, TLS certificates always verified (an extra CA file may be added for
  a controller with a private certificate; verification cannot be turned off).
* No credentials in URLs. Redirects are followed manually and only to allowed
  hosts, so an Authorization header never travels to another host.
* Timeouts, client-side rate limit, bounded retries on HTTP 429, response size
  cap, JSON only. Headers and bodies are never logged.
"""

from __future__ import annotations

import json
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass

MAX_REDIRECTS = 3
MAX_429_RETRIES = 2


class HttpError(Exception):
    def __init__(self, code: str, message: str, status: int | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


@dataclass
class RawResponse:
    status: int
    headers: dict[str, str]  # lower-case keys
    body: bytes


Transport = Callable[[str, dict[str, str], float, ssl.SSLContext, int], RawResponse]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):  # urllib hook: never follow redirects automatically
        return None


def urllib_transport(url: str, headers: dict[str, str], timeout: float, ctx: ssl.SSLContext, max_bytes: int) -> RawResponse:
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirect)
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        resp = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as e:  # non-2xx still carries headers/body
        resp = e
    except ssl.SSLError as e:
        raise HttpError("tls_failed", "The TLS certificate could not be verified. Add the controller's CA file if it uses a private certificate.") from e
    except urllib.error.URLError as e:
        if isinstance(e.reason, ssl.SSLError):
            raise HttpError("tls_failed", "The TLS certificate could not be verified. Add the controller's CA file if it uses a private certificate.") from e
        raise HttpError("unreachable", "The endpoint could not be reached.") from e
    except (TimeoutError, OSError) as e:
        raise HttpError("unreachable", "The endpoint did not respond in time.") from e
    with resp:
        body = resp.read(max_bytes + 1)
        return RawResponse(resp.status, {k.lower(): v for k, v in resp.headers.items()}, body)


def validate_https_url(url: str) -> urllib.parse.SplitResult:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https":
        raise HttpError("insecure_url", "Only https:// endpoints are allowed.")
    if not parts.hostname:
        raise HttpError("bad_url", "The endpoint has no host name.")
    if parts.username or parts.password or "@" in parts.netloc:
        raise HttpError("bad_url", "Do not put credentials in the endpoint URL.")
    if parts.query or parts.fragment:
        raise HttpError("bad_url", "The endpoint must not include a query string.")
    return parts


class ReadOnlyHttpClient:
    def __init__(
        self,
        base_url: str,
        headers: dict[str, str],
        *,
        allowed_hosts: set[str] | None = None,
        ca_file: str | None = None,
        timeout: float = 10.0,
        max_bytes: int = 5 * 1024 * 1024,
        rate_per_second: float = 5.0,
        transport: Transport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ):
        parts = validate_https_url(base_url)
        self._base = base_url.rstrip("/")
        self._headers = {"Accept": "application/json", "User-Agent": "SPECTR (read-only)", **headers}
        self._allowed = {h.lower() for h in (allowed_hosts or set())} | {parts.hostname.lower()}
        self._timeout = timeout
        self._max_bytes = max_bytes
        self._interval = 1.0 / rate_per_second
        self._last = 0.0
        self._lock = threading.Lock()
        self._transport = transport or urllib_transport
        self._sleep = sleep
        self._ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
        # Defensive: never allow anyone to weaken these.
        self._ctx.check_hostname = True
        self._ctx.verify_mode = ssl.CERT_REQUIRED

    def _throttle(self) -> None:
        with self._lock:
            wait = self._last + self._interval - time.monotonic()
            if wait > 0:
                self._sleep(wait)
            self._last = time.monotonic()

    def _url(self, path_or_url: str, params: dict | None) -> str:
        if path_or_url.startswith("https://"):
            url = path_or_url
        else:
            if not path_or_url.startswith("/") or ".." in path_or_url:
                raise HttpError("bad_path", "Invalid API path.")
            url = self._base + path_or_url
        if params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params)
        return url

    def _check_host(self, url: str) -> None:
        """Entries starting with '.' allow subdomains (e.g. '.meraki.com')."""
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").lower()
        ok = any(host == a or (a.startswith(".") and host.endswith(a)) for a in self._allowed)
        if parts.scheme != "https" or not ok or parts.username or parts.password:
            raise HttpError("redirect_blocked", "The API redirected to a host that is not allowed.")

    def get(self, path_or_url: str, params: dict | None = None) -> tuple[object, dict[str, str]]:
        url = self._url(path_or_url, params)
        retries_429 = 0
        redirects = 0
        while True:
            self._check_host(url)
            self._throttle()
            resp = self._transport(url, dict(self._headers), self._timeout, self._ctx, self._max_bytes)
            if resp.status in (301, 302, 303, 307, 308):
                redirects += 1
                loc = resp.headers.get("location")
                if not loc or redirects > MAX_REDIRECTS:
                    raise HttpError("redirect_blocked", "Too many or invalid redirects.")
                url = urllib.parse.urljoin(url, loc)
                continue
            if resp.status == 429 and retries_429 < MAX_429_RETRIES:
                retries_429 += 1
                try:
                    delay = float(resp.headers.get("retry-after", "1"))
                except ValueError:
                    delay = 1.0
                self._sleep(min(max(delay, 0.5), 10.0))
                continue
            return self._decode(resp), resp.headers

    def _decode(self, resp: RawResponse) -> object:
        if resp.status in (401, 403):
            raise HttpError("auth_failed", "The controller rejected the credentials or the account lacks read permission.", resp.status)
        if resp.status == 404:
            raise HttpError("not_found", "The API path was not found. Check the product and API version.", resp.status)
        if resp.status == 429:
            raise HttpError("rate_limited", "The controller is rate limiting requests. Try again later.", resp.status)
        if not 200 <= resp.status < 300:
            raise HttpError("http_error", f"The controller returned HTTP {resp.status}.", resp.status)
        if len(resp.body) > self._max_bytes:
            raise HttpError("too_large", "The response was larger than the safety limit.")
        ctype = resp.headers.get("content-type", "")
        if "json" not in ctype:
            raise HttpError("not_json", "The controller did not return JSON.")
        try:
            return json.loads(resp.body)
        except ValueError:
            raise HttpError("bad_json", "The controller returned malformed JSON.") from None

    def get_paged(self, path: str, params: dict | None = None, max_pages: int = 20) -> list:
        """Follows RFC 5988 ``Link: <...>; rel=next`` pagination (Meraki style)."""
        items: list = []
        next_url: str | None = self._url(path, params)
        pages = 0
        while next_url and pages < max_pages:
            data, headers = self.get(next_url)
            if not isinstance(data, list):
                raise HttpError("bad_shape", "Expected a list from the API.")
            items.extend(data)
            pages += 1
            next_url = _next_link(headers.get("link", ""))
        return items


_LINK_RE = re.compile(r'<([^>]+)>\s*;\s*rel="?next"?', re.I)


def _next_link(header: str) -> str | None:
    m = _LINK_RE.search(header)
    return m.group(1) if m else None
