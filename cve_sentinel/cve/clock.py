"""Injectable time sources so retry/backoff/rate-limit logic is testable offline."""

from __future__ import annotations

import time
from typing import Protocol, runtime_checkable


@runtime_checkable
class Clock(Protocol):
    def now(self) -> float:
        """Return a monotonic time in seconds."""
        ...


@runtime_checkable
class Sleeper(Protocol):
    def sleep(self, seconds: float) -> None:
        """Block for ``seconds`` seconds."""
        ...


class SystemClock:
    def now(self) -> float:
        return time.monotonic()


class SystemSleeper:
    def sleep(self, seconds: float) -> None:
        if seconds > 0:
            time.sleep(seconds)
