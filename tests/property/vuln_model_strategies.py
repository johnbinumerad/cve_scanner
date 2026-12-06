"""Reusable Hypothesis strategies for VulnerabilityModel and its parts."""

from __future__ import annotations

from datetime import datetime, timezone

from hypothesis import strategies as st

from cve_sentinel.model import (
    AffectedEntry,
    CvssMetric,
    Reference,
    Sourced,
    VersionRange,
    VulnerabilityModel,
)

# Unicode text without surrogates (Hypothesis default) and without NULs.
text = st.text(alphabet=st.characters(blacklist_categories=("Cs",), blacklist_characters="\x00"), max_size=30)
short = st.text(min_size=1, max_size=15, alphabet=st.characters(blacklist_categories=("Cs",), blacklist_characters="\x00"))
opt_text = st.none() | text

cve_ids = st.builds(
    lambda y, n: f"CVE-{y}-{n}",
    st.integers(1999, 2099),
    st.integers(0, 10_000_000).map(lambda n: f"{n:04d}"),
)

sourced_text = st.builds(Sourced[str], value=text, source=short)

version_ranges = st.builds(
    VersionRange,
    version=short,
    status=st.sampled_from(["affected", "unaffected", "unknown"]),
    less_than=opt_text,
    less_than_or_equal=opt_text,
    version_type=opt_text,
)

affected_entries = st.builds(
    AffectedEntry,
    vendor=opt_text,
    product=opt_text,
    package_name=opt_text,
    purl=opt_text,
    cpes=st.lists(short, max_size=3),
    versions=st.lists(version_ranges, max_size=4),
    default_status=opt_text,
    source=short,
)

cvss_metrics = st.builds(
    CvssMetric,
    version=st.sampled_from(["3.1", "4.0"]),
    base_score=st.floats(min_value=0, max_value=10, allow_nan=False, allow_infinity=False),
    severity=short,
    vector=short,
    source=short,
)

references = st.builds(Reference, url=short, tags=st.lists(short, max_size=3))

datetimes = st.datetimes(
    min_value=datetime(1990, 1, 1),
    max_value=datetime(2100, 1, 1),
    timezones=st.just(timezone.utc),
)

vulnerability_models = st.builds(
    VulnerabilityModel,
    cve_id=cve_ids,
    descriptions=st.lists(sourced_text, max_size=3),
    affected=st.lists(affected_entries, max_size=3),
    metrics=st.lists(cvss_metrics, max_size=3),
    cwes=st.lists(sourced_text, max_size=3),
    references=st.lists(references, max_size=3),
    published=st.none() | datetimes,
    modified=st.none() | datetimes,
)
