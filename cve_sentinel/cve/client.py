"""CVE record client: validation, cache-first fetch, retry/backoff, 429 handling.

Network access goes through an injected ``Transport`` so all policy logic
(retries, backoff, rate limiting, stale fallback) is testable offline. The
API base URL, proxy and timeouts come from configuration; credentials are
read from environment variables only (Req 4.6).
"""
from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Protocol, runtime_checkable
from urllib.parse import quote

from cve_sentinel import __version__
from cve_sentinel.cve.cache import Cache
from cve_sentinel.cve.clock import Clock, Sleeper
from cve_sentinel.cve.ratelimit import RateLimiter
from cve_sentinel.errors import RuntimeSentinelError, UsageError

CVE_ID_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")  # ASCII digits only; use fullmatch()

MAX_RETRIES = 3  # retries after the first attempt for network/5xx (Req 1.4)
MAX_CONSECUTIVE_429 = 5  # Req 4.4
BACKOFF_BASE_S = 1.0
RATE_LIMIT_WAIT_CAP_S = 60.0

#: Environment variable holding an optional API credential (Req 4.6).
CREDENTIAL_ENV_VAR = "CVE_SENTINEL_API_TOKEN"
#: Path template appended to the configured base URL.
RECORD_PATH_TEMPLATE = "/cve/{cve_id}"


# --------------------------------------------------------------------------
# Errors
# --------------------------------------------------------------------------
class InvalidCVEId(UsageError):
    def __init__(self, value: str) -> None:
        self.value = value
        super().__init__(f"invalid CVE ID: {value!r} (expected CVE-<year>-<4+ digits>)")


class CVENotFound(RuntimeSentinelError):
    def __init__(self, cve_id: str) -> None:
        self.cve_id = cve_id
        super().__init__(f"CVE not found: {cve_id}")


class CVEFetchError(RuntimeSentinelError):
    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(f"failed to fetch CVE record: {reason}")


class RateLimitError(RuntimeSentinelError):
    def __init__(self, last_wait: float) -> None:
        self.last_wait = last_wait
        super().__init__(
            f"rate limited after {MAX_CONSECUTIVE_429} consecutive HTTP 429 responses "
            f"(last wait {last_wait:g}s)"
        )


class TransportError(Exception):
    """Raised by a Transport for network-level failures (DNS, connect, timeout)."""


# --------------------------------------------------------------------------
# Transport
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class TransportResponse:
    status: int
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes = b""


@runtime_checkable
class Transport(Protocol):
    def get(self, url: str, headers: Mapping[str, str], timeout: float) -> TransportResponse:
        """Perform a GET. Raise ``TransportError`` on network failure."""
        ...


class HttpxTransport:
    """``Transport`` backed by httpx, with optional explicit proxy configuration.

    With no explicit proxy, httpx still honors ``HTTP(S)_PROXY``/``NO_PROXY``
    environment variables (Req 1.5).
    """

    def __init__(self, proxy: Any | None = None) -> None:
        import httpx

        mounts: dict[str, Any] | None = None
        if proxy is not None and (proxy.http or proxy.https):
            mounts = {}
            for host in proxy.no_proxy:
                mounts[f"all://{host}"] = None
            if proxy.http:
                mounts["http://"] = httpx.HTTPTransport(proxy=proxy.http)
            if proxy.https:
                mounts["https://"] = httpx.HTTPTransport(proxy=proxy.https)
        self._httpx = httpx
        self._client = httpx.Client(mounts=mounts, follow_redirects=False)

    def get(self, url: str, headers: Mapping[str, str], timeout: float) -> TransportResponse:
        try:
            resp = self._client.get(url, headers=dict(headers), timeout=timeout)
        except self._httpx.HTTPError as exc:
            raise TransportError(f"{type(exc).__name__}: {exc}") from exc
        return TransportResponse(
            status=resp.status_code, headers=dict(resp.headers), body=resp.content
        )

    def close(self) -> None:
        self._client.close()


# --------------------------------------------------------------------------
# Client
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class FetchResult:
    record: dict[str, Any]
    retrieved_at: datetime
    stale: bool


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _header(headers: Mapping[str, str], name: str) -> str | None:
    lname = name.lower()
    for key, value in headers.items():
        if key.lower() == lname:
            return value
    return None


class CVEClient:
    def __init__(
        self,
        cfg: Any,
        cache: Cache,
        limiter: RateLimiter,
        transport: Transport,
        clock: Clock,
        sleeper: Sleeper,
        *,
        env: Mapping[str, str] | None = None,
        wall_clock: Callable[[], datetime] = _utcnow,
    ) -> None:
        """``cfg`` is a ``ConfigModel`` (uses ``api`` and ``cache.ttl_hours``)."""
        self._cfg = cfg
        self._cache = cache
        self._limiter = limiter
        self._transport = transport
        self._clock = clock  # monotonic source; retained for injection symmetry
        self._sleeper = sleeper
        self._env: Mapping[str, str] = env if env is not None else {}
        self._wall_clock = wall_clock

    # -- public ---------------------------------------------------------
    def get(self, cve_id: str, refresh: bool = False) -> FetchResult:
        if not isinstance(cve_id, str) or CVE_ID_RE.fullmatch(cve_id) is None:
            raise InvalidCVEId(str(cve_id))

        entry = self._cache.get(cve_id)
        ttl_s = float(self._cfg.cache.ttl_hours) * 3600.0
        if entry is not None and not refresh:
            age = (self._wall_clock() - entry.retrieved_at).total_seconds()
            if age < ttl_s:
                return FetchResult(entry.record, entry.retrieved_at, stale=False)

        try:
            record = self._request_with_policy(cve_id)
        except CVEFetchError:
            if entry is not None:
                return FetchResult(entry.record, entry.retrieved_at, stale=True)
            raise

        now = self._wall_clock()
        self._cache.put(cve_id, record, now)
        return FetchResult(record, now, stale=False)

    # -- internals ------------------------------------------------------
    def _headers(self) -> dict[str, str]:
        ua = f"CVE-Sentinel/{__version__}"
        suffix = getattr(self._cfg.api, "user_agent_suffix", "")
        if suffix:
            ua = f"{ua} {suffix}"
        headers = {"User-Agent": ua, "Accept": "application/json"}
        token = self._env.get(CREDENTIAL_ENV_VAR)
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def _url(self, cve_id: str) -> str:
        base = str(self._cfg.api.base_url).rstrip("/")
        return base + RECORD_PATH_TEMPLATE.format(cve_id=quote(cve_id, safe=""))

    def _retry_after(self, headers: Mapping[str, str]) -> float | None:
        raw = _header(headers, "Retry-After")
        if raw is None:
            return None
        raw = raw.strip()
        try:
            value = float(raw)
        except ValueError:
            try:
                when = parsedate_to_datetime(raw)
            except (TypeError, ValueError):
                return None
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
            value = (when - self._wall_clock()).total_seconds()
        return max(0.0, value)

    def _request_with_policy(self, cve_id: str) -> dict[str, Any]:
        url = self._url(cve_id)
        headers = self._headers()
        timeout = float(self._cfg.api.timeout_s)

        transient_failures = 0  # network/5xx failures so far
        consecutive_429 = 0
        last_wait = 0.0

        while True:
            self._limiter.acquire()
            try:
                resp = self._transport.get(url, headers, timeout)
            except TransportError as exc:
                consecutive_429 = 0
                reason = f"network error: {exc}"
                if transient_failures >= MAX_RETRIES:
                    raise CVEFetchError(reason) from exc
                self._backoff(transient_failures)
                transient_failures += 1
                continue

            status = resp.status
            if status == 429:
                consecutive_429 += 1
                if consecutive_429 >= MAX_CONSECUTIVE_429:
                    raise RateLimitError(last_wait)
                wait = self._retry_after(resp.headers)
                if wait is None:
                    wait = min(
                        RATE_LIMIT_WAIT_CAP_S,
                        BACKOFF_BASE_S * (2 ** (consecutive_429 - 1)),
                    )
                last_wait = wait
                self._sleeper.sleep(wait)
                continue

            consecutive_429 = 0
            if status >= 500:
                if transient_failures >= MAX_RETRIES:
                    raise CVEFetchError(f"HTTP {status} from server")
                self._backoff(transient_failures)
                transient_failures += 1
                continue
            if status == 404:
                raise CVENotFound(cve_id)
            if status != 200:
                raise CVEFetchError(f"unexpected HTTP status {status}")
            try:
                record = json.loads(resp.body)
            except (ValueError, UnicodeDecodeError) as exc:
                raise CVEFetchError("response body is not valid JSON") from exc
            if not isinstance(record, dict):
                raise CVEFetchError("response JSON is not an object")
            return record

    def _backoff(self, attempt: int) -> None:
        self._sleeper.sleep(BACKOFF_BASE_S * (2**attempt))
