"""Property test for HTTP 429 handling in CVEClient."""
import json

from hypothesis import given, settings, strategies as st

from cve_sentinel.config.model import ConfigModel
from cve_sentinel.cve.cache import SqliteCache
from cve_sentinel.cve.client import (
    CVEClient,
    RateLimitError,
    TransportResponse,
)
from cve_sentinel.cve.ratelimit import RateLimiter

CVE = "CVE-2024-12345"
REC = {"cveMetadata": {"cveId": CVE}}


class _Time:
    def __init__(self):
        self.t = 0.0
        self.sleeps: list[float] = []

    def now(self):
        return self.t

    def sleep(self, s):
        self.sleeps.append(s)
        self.t += s


class _Transport:
    def __init__(self, script):
        self.script = list(script)
        self.calls = 0

    def get(self, url, headers, timeout):
        self.calls += 1
        return self.script.pop(0)


def _r429(retry_after):
    h = {} if retry_after is None else {"Retry-After": str(retry_after)}
    return TransportResponse(429, h, b"")


_ok = TransportResponse(200, {}, json.dumps(REC).encode())
_5xx = TransportResponse(503, {}, b"")

# A step is either a 429 (with optional integer Retry-After) or a 503 (resets the 429 run).
_step = st.one_of(
    st.tuples(st.just(429), st.one_of(st.none(), st.integers(0, 300))),
    st.tuples(st.just(503), st.none()),
)


def _model(steps):
    """Reference model: returns (expected_sleeps, expected_last_wait_or_None_if_success, calls)."""
    sleeps, run, last_wait, transient, calls = [], 0, 0.0, 0, 0
    for kind, ra in steps:
        calls += 1
        if kind == 429:
            run += 1
            if run >= 5:
                return sleeps, last_wait, calls
            last_wait = float(ra) if ra is not None else min(60.0, 2.0 ** (run - 1))
            sleeps.append(last_wait)
        else:
            run = 0
            sleeps.append(1.0 * 2**transient)
            transient += 1
    return sleeps, None, calls + 1


# Feature: cve-sentinel, Property 5: 429 handling respects Retry-After and bounds waits
# **Validates: Requirements 4.2, 4.3, 4.4, 4.5**
@settings(max_examples=200, deadline=None)
@given(steps=st.lists(_step, min_size=1, max_size=20).filter(
    lambda s: sum(1 for k, _ in s if k == 503) <= 3))
def test_429_handling(steps):
    expected_sleeps, expected_last, expected_calls = _model(steps)
    ft = _Time()
    script = [_r429(ra) if k == 429 else _5xx for k, ra in steps] + [_ok]
    transport = _Transport(script)
    client = CVEClient(
        ConfigModel(), SqliteCache(":memory:"), RateLimiter(1000, 1000, ft, ft),
        transport, ft, ft,
    )
    if expected_last is None:
        assert client.get(CVE).record == REC
    else:
        try:
            client.get(CVE)
        except RateLimitError as exc:
            assert exc.last_wait == expected_last
        else:
            raise AssertionError("expected RateLimitError")
    assert ft.sleeps == expected_sleeps
    assert transport.calls == expected_calls
