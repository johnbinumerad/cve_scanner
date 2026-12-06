"""Property test for the CVE client retry policy (offline, fake transport/sleeper)."""
import json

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
REC = {"cveMetadata": {"cveId": CVE}}


class _FakeTime:
    def __init__(self):
        self.t = 0.0
        self.sleeps: list[float] = []

    def now(self):
        return self.t

    def sleep(self, s):
        self.sleeps.append(s)
        self.t += s


class _Transport:
    """Plays a script of failures, then returns success forever."""

    def __init__(self, failures):
        self.failures = list(failures)
        self.calls = 0

    def get(self, url, headers, timeout):
        self.calls += 1
        if self.failures:
            f = self.failures.pop(0)
            if f == "net":
                raise TransportError("boom")
            return TransportResponse(f, {}, b"")
        return TransportResponse(200, {}, json.dumps(REC).encode())


def _client(transport):
    sleeper = _FakeTime()
    limiter_time = _FakeTime()  # separate so limiter waits don't pollute backoff sleeps
    client = CVEClient(
        ConfigModel(),
        SqliteCache(":memory:"),
        RateLimiter(10_000, 10_000, limiter_time, limiter_time),
        transport,
        sleeper,
        sleeper,
    )
    return client, sleeper


failure = st.one_of(st.just("net"), st.integers(min_value=500, max_value=599))


# Feature: cve-sentinel, Property 5: Retry policy
@settings(max_examples=100, deadline=None)
@given(failures=st.lists(failure, min_size=0, max_size=8))
def test_retry_policy_bounds(failures):
    """**Validates: Requirements 1.5, 1.6**"""
    transport = _Transport(failures)
    client, sleeper = _client(transport)
    n = len(failures)
    if n <= 3:
        res = client.get(CVE)
        assert res.record == REC
        assert transport.calls == n + 1
        assert sleeper.sleeps == [1.0 * 2**i for i in range(n)]
    else:
        with pytest.raises(CVEFetchError):
            client.get(CVE)
        # first attempt + at most 3 retries
        assert transport.calls == 4
        assert sleeper.sleeps == [1.0, 2.0, 4.0]
