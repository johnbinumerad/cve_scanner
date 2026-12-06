"""Property test for the token-bucket rate limiter (offline, fake Clock/Sleeper)."""

from __future__ import annotations

from hypothesis import given, settings, strategies as st

from cve_sentinel.cve.ratelimit import RateLimiter

EPS = 1e-6


class FakeClock:
    def __init__(self, start: float = 0.0) -> None:
        self.t = start

    def now(self) -> float:
        return self.t


class FakeSleeper:
    """Advances the fake clock instead of blocking."""

    def __init__(self, clock: FakeClock) -> None:
        self.clock = clock
        self.total = 0.0

    def sleep(self, seconds: float) -> None:
        assert seconds >= 0
        self.clock.t += seconds
        self.total += seconds


# Each step: (idle time before the call in seconds, number of acquires in a row)
steps_strategy = st.lists(
    st.tuples(
        st.floats(min_value=0.0, max_value=5.0, allow_nan=False, allow_infinity=False),
        st.integers(min_value=1, max_value=10),
    ),
    min_size=1,
    max_size=30,
)


# Feature: cve-sentinel, Property 6: Rate limiter never exceeds its configured rate
# **Validates: Requirements 4.1**
@settings(max_examples=100)
@given(
    rate=st.floats(min_value=0.1, max_value=50.0, allow_nan=False, allow_infinity=False),
    burst=st.integers(min_value=1, max_value=10),
    start=st.floats(min_value=0.0, max_value=1000.0, allow_nan=False, allow_infinity=False),
    steps=steps_strategy,
)
def test_rate_limiter_never_exceeds_configured_rate(rate, burst, start, steps):
    clock = FakeClock(start)
    sleeper = FakeSleeper(clock)
    limiter = RateLimiter(rate=rate, burst=burst, clock=clock, sleeper=sleeper)

    grants: list[float] = []
    for idle, count in steps:
        clock.t += idle
        for _ in range(count):
            limiter.acquire()
            grants.append(clock.now())

    # Grant times are non-decreasing.
    assert grants == sorted(grants)

    # Any window of consecutive grants i..j (inclusive) has length w = t_j - t_i
    # and must contain no more than burst + rate * w grants.
    n = len(grants)
    for i in range(n):
        for j in range(i, n):
            window = grants[j] - grants[i]
            assert (j - i + 1) <= burst + rate * window + EPS

    # Window anchored at limiter creation: grants up to t_j <= burst + rate*(t_j - start).
    for j in range(n):
        assert (j + 1) <= burst + rate * (grants[j] - start) + EPS
