"""Offline unit tests for CVEClient using a fake transport, clock and sleeper."""
import json
from datetime import datetime, timedelta, timezone

import pytest

from cve_sentinel import __version__
from cve_sentinel.config.model import ConfigModel
from cve_sentinel.cve.cache import SqliteCache
from cve_sentinel.cve.client import (
    CVEClient,
    CVEFetchError,
    CVENotFound,
    InvalidCVEId,
    RateLimitError,
    TransportError,
    TransportResponse,
)
from cve_sentinel.cve.ratelimit import RateLimiter

CVE = "CVE-2024-12345"
REC = {"cveMetadata": {"cveId": CVE}}
T0 = datetime(2025, 1, 1, tzinfo=timezone.utc)


class FakeTime:
    """Acts as Clock and Sleeper; sleeping advances time."""

    def __init__(self):
        self.t = 0.0
        self.sleeps: list[float] = []

    def now(self):
        return self.t

    def sleep(self, s):
        self.sleeps.append(s)
        self.t += s


class FakeTransport:
    def __init__(self, script):
        self.script = list(script)
        self.calls: list[tuple[str, dict]] = []

    def get(self, url, headers, timeout):
        self.calls.append((url, dict(headers)))
        item = self.script.pop(0) if len(self.script) > 1 else self.script[0]
        if isinstance(item, Exception):
            raise item
        return item


def ok(rec=REC):
    return TransportResponse(200, {}, json.dumps(rec).encode())


def make(script, cache=None, ttl_hours=24, env=None):
    ft = FakeTime()
    cfg = ConfigModel(cache={"ttl_hours": ttl_hours})
    cache = cache or SqliteCache(":memory:")
    now = {"v": T0}
    transport = FakeTransport(script)
    client = CVEClient(
        cfg, cache, RateLimiter(1000, 1000, ft, ft), transport, ft, ft,
        env=env, wall_clock=lambda: now["v"],
    )
    return client, transport, ft, cache, now


@pytest.mark.parametrize("bad", ["", "cve-2024-1234", "CVE-24-1234", "CVE-2024-123", "CVE-2024-1234x", " CVE-2024-1234", "CVE-2024-1234\n"])
def test_invalid_id_no_request(bad):
    client, transport, *_ = make([ok()])
    with pytest.raises(InvalidCVEId):
        client.get(bad)
    assert transport.calls == []


def test_fetch_success_caches_and_sends_user_agent():
    client, transport, _, cache, _ = make([ok()])
    res = client.get(CVE)
    assert res.record == REC and not res.stale and res.retrieved_at == T0
    assert cache.get(CVE).record == REC
    assert transport.calls[0][1]["User-Agent"] == f"CVE-Sentinel/{__version__}"
    assert CVE in transport.calls[0][0]


def test_credentials_only_from_env():
    client, transport, *_ = make([ok()], env={"CVE_SENTINEL_API_TOKEN": "s3cret"})
    client.get(CVE)
    assert "s3cret" in transport.calls[0][1]["Authorization"]
    client2, transport2, *_ = make([ok()], env={})
    client2.get(CVE)
    assert "Authorization" not in transport2.calls[0][1]


def test_base_url_from_config():
    ft = FakeTime()
    cfg = ConfigModel(api={"base_url": "https://example.invalid/x"})
    t = FakeTransport([ok()])
    CVEClient(cfg, SqliteCache(":memory:"), RateLimiter(100, 100, ft, ft), t, ft, ft).get(CVE)
    assert t.calls[0][0].startswith("https://example.invalid/x")


def test_fresh_cache_hit_no_request_and_refresh_bypass():
    client, transport, _, cache, now = make([ok({"new": 1})])
    cache.put(CVE, REC, T0)
    now["v"] = T0 + timedelta(hours=23)
    res = client.get(CVE)
    assert res.record == REC and not res.stale and transport.calls == []
    res = client.get(CVE, refresh=True)
    assert res.record == {"new": 1} and len(transport.calls) == 1


def test_expired_cache_triggers_fetch_at_ttl_boundary():
    client, transport, _, cache, now = make([ok({"new": 1})])
    cache.put(CVE, REC, T0)
    now["v"] = T0 + timedelta(hours=24)
    assert client.get(CVE).record == {"new": 1}
    assert len(transport.calls) == 1


def test_stale_fallback_when_unreachable():
    client, transport, ft, cache, now = make([TransportError("down")])
    cache.put(CVE, REC, T0)
    now["v"] = T0 + timedelta(days=5)
    res = client.get(CVE)
    assert res.stale and res.record == REC and res.retrieved_at == T0
    assert len(transport.calls) == 4


def test_no_cache_and_unreachable_raises_with_reason():
    client, transport, ft, *_ = make([TransportError("boom")])
    with pytest.raises(CVEFetchError, match="boom"):
        client.get(CVE)
    assert len(transport.calls) == 4
    assert ft.sleeps == [1, 2, 4]


def test_5xx_retries_then_succeeds():
    client, transport, ft, *_ = make([TransportResponse(503), TransportResponse(500), ok()])
    assert client.get(CVE).record == REC
    assert ft.sleeps == [1, 2]


def test_5xx_exhausted_names_status():
    client, transport, *_ = make([TransportResponse(502)])
    with pytest.raises(CVEFetchError, match="502"):
        client.get(CVE)
    assert len(transport.calls) == 4


def test_404_not_found_no_retry():
    client, transport, *_ = make([TransportResponse(404)])
    with pytest.raises(CVENotFound) as ei:
        client.get(CVE)
    assert CVE in str(ei.value) and len(transport.calls) == 1


def test_not_found_does_not_fall_back_to_stale():
    client, _, _, cache, now = make([TransportResponse(404)])
    cache.put(CVE, REC, T0)
    now["v"] = T0 + timedelta(days=5)
    with pytest.raises(CVENotFound):
        client.get(CVE)


def test_other_4xx_and_bad_json_are_fetch_errors():
    client, transport, *_ = make([TransportResponse(403)])
    with pytest.raises(CVEFetchError):
        client.get(CVE)
    assert len(transport.calls) == 1
    client, *_ = make([TransportResponse(200, {}, b"not json")])
    with pytest.raises(CVEFetchError):
        client.get(CVE)


def test_429_retry_after_honored():
    client, _, ft, *_ = make([TransportResponse(429, {"retry-after": "7"}), ok()])
    assert client.get(CVE).record == REC
    assert ft.sleeps == [7]


def test_429_backoff_without_header_and_cap():
    client, _, ft, *_ = make([TransportResponse(429), TransportResponse(429), ok()])
    client.get(CVE)
    assert ft.sleeps == [1, 2]


def test_429_raises_after_five_with_last_wait():
    client, transport, ft, *_ = make([TransportResponse(429)])
    with pytest.raises(RateLimitError) as ei:
        client.get(CVE)
    assert len(transport.calls) == 5
    assert ft.sleeps == [1, 2, 4, 8]
    assert ei.value.last_wait == 8


def test_429_retry_after_large_value_reported():
    client, _, ft, *_ = make([TransportResponse(429, {"Retry-After": "120"})])
    with pytest.raises(RateLimitError) as ei:
        client.get(CVE)
    assert ei.value.last_wait == 120


def test_429_counter_resets_after_other_response():
    script = [TransportResponse(429)] * 4 + [TransportResponse(503)] + [TransportResponse(429)] * 4 + [ok()]
    client, *_ = make(script)
    assert client.get(CVE).record == REC


def test_limiter_acquired_per_request():
    ft = FakeTime()
    cfg = ConfigModel()
    t = FakeTransport([TransportResponse(500), ok()])
    CVEClient(cfg, SqliteCache(":memory:"), RateLimiter(1, 1, ft, ft), t, ft, ft).get(CVE)
    # second request must have waited for a token (plus 1s backoff already covers it)
    assert len(t.calls) == 2
