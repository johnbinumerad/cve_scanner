"""Property tests for cache freshness and stale fallback (offline)."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from hypothesis import given, settings, strategies as st

from cve_sentinel.config.model import ConfigModel
from cve_sentinel.cve.cache import SqliteCache
from cve_sentinel.cve.client import (
    CVEClient,
    CVEFetchError,
    TransportError,
    TransportResponse,
)
from cve_sentinel.cve.ratelimit import RateLimiter

CVE = "CVE-2024-12345"
OLD = {"cveMetadata": {"cveId": CVE}, "src": "cache"}
NEW = {"cveMetadata": {"cveId": CVE}, "src": "api"}
T0 = datetime(2025, 1, 1, tzinfo=timezone.utc)


class _Time:
    def __init__(self) -> None:
        self.t = 0.0

    def now(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.t += s


class _Transport:
    def __init__(self, response) -> None:
        self.response = response
        self.calls = 0

    def get(self, url, headers, timeout):
        self.calls += 1
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


def _setup(ttl_hours: int, age_s: int, response, with_entry: bool = True):
    ft = _Time()
    cache = SqliteCache(":memory:")
    if with_entry:
        cache.put(CVE, OLD, T0 - timedelta(seconds=age_s))
    transport = _Transport(response)
    client = CVEClient(
        ConfigModel(cache={"ttl_hours": ttl_hours}),
        cache,
        RateLimiter(1000, 1000, ft, ft),
        transport,
        ft,
        ft,
        wall_clock=lambda: T0,
    )
    return client, transport


def _ok():
    return TransportResponse(200, {}, json.dumps(NEW).encode())


@st.composite
def ttl_and_age(draw):
    ttl_hours = draw(st.integers(min_value=1, max_value=240))
    ttl_s = ttl_hours * 3600
    # Bias toward the boundary as well as arbitrary ages.
    age = draw(
        st.one_of(
            st.integers(min_value=0, max_value=ttl_s * 3),
            st.integers(min_value=max(0, ttl_s - 2), max_value=ttl_s + 2),
        )
    )
    return ttl_hours, age


# Feature: cve-sentinel, Property 3: Cache freshness governs API calls
# **Validates: Requirements 3.2, 3.3, 3.4**
@settings(max_examples=100, deadline=None)
@given(params=ttl_and_age(), refresh=st.booleans(), present=st.booleans())
def test_cache_freshness_governs_api_calls(params, refresh, present):
    ttl_hours, age = params
    client, transport = _setup(ttl_hours, age, _ok(), with_entry=present)
    result = client.get(CVE, refresh=refresh)
    expect_call = (not present) or refresh or age >= ttl_hours * 3600
    assert (transport.calls > 0) == expect_call
    if expect_call:
        assert result.record == NEW and not result.stale
    else:
        assert result.record == OLD and not result.stale


# Feature: cve-sentinel, Property 4: Stale fallback on unreachable API
# **Validates: Requirements 3.5**
@settings(max_examples=100, deadline=None)
@given(
    ttl_hours=st.integers(min_value=1, max_value=240),
    extra=st.integers(min_value=0, max_value=10**7),
    refresh=st.booleans(),
    failure=st.sampled_from(
        [TransportError("down"), TransportResponse(503), TransportResponse(500)]
    ),
)
def test_stale_fallback_when_api_unreachable(ttl_hours, extra, refresh, failure):
    age = ttl_hours * 3600 + extra  # expired (or refresh forced)
    client, transport = _setup(ttl_hours, age, failure)
    result = client.get(CVE, refresh=refresh)
    assert result.stale is True
    assert result.record == OLD
    assert transport.calls >= 1


@settings(max_examples=25, deadline=None)
@given(ttl_hours=st.integers(min_value=1, max_value=48))
def test_unreachable_without_entry_raises(ttl_hours):
    client, _ = _setup(ttl_hours, 0, TransportError("down"), with_entry=False)
    with pytest.raises(CVEFetchError):
        client.get(CVE)
