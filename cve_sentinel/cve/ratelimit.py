"""Token-bucket rate limiter with injected clock and sleeper."""

from __future__ import annotations

import threading

from cve_sentinel.cve.clock import Clock, Sleeper, SystemClock, SystemSleeper


class RateLimiter:
    """Token bucket.

    The bucket holds at most ``burst`` tokens and refills at ``rate`` tokens per
    second. ``acquire()`` consumes one token, blocking via the injected sleeper
    until one is available. Over any window of length ``w`` the number of grants
    never exceeds ``burst + rate * w``.
    """

    def __init__(
        self,
        rate: float,
        burst: int = 1,
        clock: Clock | None = None,
        sleeper: Sleeper | None = None,
    ) -> None:
        if rate <= 0:
            raise ValueError("rate must be > 0")
        if burst < 1:
            raise ValueError("burst must be >= 1")
        self._rate = float(rate)
        self._burst = float(burst)
        self._clock: Clock = clock or SystemClock()
        self._sleeper: Sleeper = sleeper or SystemSleeper()
        self._tokens = self._burst
        self._last = self._clock.now()
        self._lock = threading.Lock()

    def _refill(self) -> None:
        now = self._clock.now()
        elapsed = now - self._last
        if elapsed > 0:
            self._tokens = min(self._burst, self._tokens + elapsed * self._rate)
        self._last = max(self._last, now)

    def acquire(self) -> None:
        """Block until a token is available, then consume it."""
        while True:
            with self._lock:
                self._refill()
                if self._tokens >= 1.0 - 1e-9:
                    self._tokens = max(0.0, self._tokens - 1.0)
                    return
                wait = (1.0 - self._tokens) / self._rate
            self._sleeper.sleep(wait)
