"""Property test for CVE ID validation (Requirements 1.1, 1.2)."""
import json
import re
from datetime import datetime, timezone

from hypothesis import given, settings, strategies as st

import pytest

from cve_sentinel.config.model import ConfigModel
from cve_sentinel.cve.cache import SqliteCache
from cve_sentinel.cve.client import CVEClient, InvalidCVEId, TransportResponse
from cve_sentinel.cve.ratelimit import RateLimiter

# Independent oracle: ASCII digits only, exactly 4-digit year, 4+ digit sequence.
ORACLE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


class _Time:
    def now(self) -> float:
        return 0.0

    def sleep(self, s: float) -> None:
        pass


class _RecordingTransport:
    def __init__(self, cve_id_holder: list) -> None:
        self.calls: list[str] = []

    def get(self, url, headers, timeout):
        self.calls.append(url)
        return TransportResponse(200, {}, json.dumps({"cveMetadata": {}}).encode())


def _client():
    t = _Time()
    transport = _RecordingTransport([])
    client = CVEClient(
        ConfigModel(), SqliteCache(":memory:"), RateLimiter(1000, 1000, t, t),
        transport, t, t, env={},
        wall_clock=lambda: datetime(2025, 1, 1, tzinfo=timezone.utc),
    )
    return client, transport


valid_ids = st.builds(
    lambda y, n: f"CVE-{y}-{n}",
    st.text("0123456789", min_size=4, max_size=4),
    st.text("0123456789", min_size=4, max_size=12),
)

# Mix of structured near-misses and arbitrary text (incl. unicode digits, whitespace).
near_miss = st.builds(
    lambda p, y, s, n, suf: f"{p}-{y}-{n}{suf}" if s else f"{p}{y}{n}{suf}",
    st.sampled_from(["CVE", "cve", "Cve", "CVE ", " CVE", "CV", "CVEE", ""]),
    st.text("0123456789٣", min_size=0, max_size=6),
    st.booleans(),
    st.text("0123456789٣", min_size=0, max_size=8),
    st.sampled_from(["", "x", "\n", " ", "-1"]),
)
# Right shape but with non-ASCII decimal digits (e.g. Arabic-Indic) must be rejected.
unicode_digit_ids = st.builds(
    lambda y, n: f"CVE-{y}-{n}",
    st.text("٠١٢٣٤٥٦٧٨٩0123456789", min_size=4, max_size=4),
    st.text("٠١٢٣٤٥٦٧٨٩0123456789", min_size=4, max_size=8),
)
candidates = st.one_of(valid_ids, near_miss, unicode_digit_ids, st.text(max_size=30))


# Feature: cve-sentinel, Property 1: CVE ID validation accepts exactly the specified pattern
# **Validates: Requirements 1.1, 1.2**
@settings(max_examples=200, deadline=None)
@given(candidates)
def test_cve_id_validation_accepts_exactly_pattern(candidate):
    client, transport = _client()
    if ORACLE.fullmatch(candidate):
        client.get(candidate)
        assert len(transport.calls) == 1
    else:
        with pytest.raises(InvalidCVEId):
            client.get(candidate)
        assert transport.calls == []
