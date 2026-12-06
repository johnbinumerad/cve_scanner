"""Property test: schema-invalid CVE records report a failing field path.

# Feature: cve-sentinel, Property 9: Schema-invalid records report a field path

**Validates: Requirements 2.7**
"""
from __future__ import annotations

import copy
import uuid

import pytest
from hypothesis import given, strategies as st

from cve_sentinel.normalize.normalizer import RecordValidationError, normalize


def _valid_record(year: int, number: int, text: str) -> dict:
    return {
        "dataType": "CVE_RECORD",
        "dataVersion": "5.1.0",
        "cveMetadata": {
            "cveId": f"CVE-{year}-{number}",
            "assignerOrgId": str(uuid.UUID(int=number + 1, version=4)),
            "state": "PUBLISHED",
        },
        "containers": {
            "cna": {
                "providerMetadata": {"orgId": str(uuid.UUID(int=number + 1, version=4))},
                "descriptions": [{"lang": "en", "value": text}],
                "affected": [
                    {
                        "vendor": "acme",
                        "product": "widget",
                        "versions": [{"version": "1.0", "status": "affected"}],
                    }
                ],
                "references": [{"url": "https://example.com/advisory"}],
            }
        },
    }


# Each mutation: (location as key/index tuple, kind, replacement for "set").
# "delete" removes a required key; "set" injects a schema-violating value.
_MUTATIONS = [
    (("dataType",), "delete", None),
    (("dataVersion",), "delete", None),
    (("cveMetadata",), "delete", None),
    (("containers",), "delete", None),
    (("dataType",), "set", "NOT_A_CVE_RECORD"),
    (("dataVersion",), "set", "not-a-version"),
    (("cveMetadata", "cveId"), "delete", None),
    (("cveMetadata", "cveId"), "set", "NOT-A-CVE-ID"),
    (("cveMetadata", "assignerOrgId"), "set", "not-a-uuid"),
    (("cveMetadata", "assignerOrgId"), "delete", None),
    (("containers", "cna"), "delete", None),
    (("containers", "cna", "providerMetadata"), "delete", None),
    (("containers", "cna", "descriptions"), "set", []),
    (("containers", "cna", "descriptions"), "set", "not-a-list"),
    (("containers", "cna", "descriptions", 0, "lang"), "delete", None),
    (("containers", "cna", "descriptions", 0, "value"), "delete", None),
    (("containers", "cna", "affected"), "set", []),
    (("containers", "cna", "references"), "set", []),
    (("containers", "cna", "references", 0, "url"), "set", 123),
    (("containers", "cna", "references", 0, "url"), "delete", None),
]


def _format(parts: tuple) -> str:
    out = ""
    for p in parts:
        out += f"[{p}]" if isinstance(p, int) else (f".{p}" if out else str(p))
    return out


def _apply(record: dict, loc: tuple, kind: str, value) -> dict:
    rec = copy.deepcopy(record)
    parent = rec
    for p in loc[:-1]:
        parent = parent[p]
    if kind == "delete":
        del parent[loc[-1]]
    else:
        parent[loc[-1]] = value
    return rec


@pytest.mark.parametrize("loc,kind,value", _MUTATIONS)
def test_each_mutation_is_rejected_with_path(loc, kind, value):
    """Sanity: the base record is valid and every mutation is invalid with a path."""
    base = _valid_record(2024, 1234, "text")
    normalize(base)
    with pytest.raises(RecordValidationError) as ei:
        normalize(_apply(base, loc, kind, value))
    assert ei.value.field_path


@given(
    year=st.integers(min_value=1999, max_value=2099),
    number=st.integers(min_value=1000, max_value=9_999_999),
    text=st.text(min_size=1, max_size=40),
    mutation=st.sampled_from(_MUTATIONS),
)
def test_invalid_records_report_field_path(year, number, text, mutation):
    # Feature: cve-sentinel, Property 9: Schema-invalid records report a field path
    loc, kind, value = mutation
    record = _apply(_valid_record(year, number, text), loc, kind, value)

    with pytest.raises(RecordValidationError) as excinfo:
        normalize(record)

    err = excinfo.value
    assert err.field_path
    assert err.message
    assert err.field_path in str(err)

    # The reported path identifies the failing location: for deletions it is the
    # missing key itself (or the parent when the parent is reported); for injected
    # values it is the mutated location or an ancestor/descendant of it.
    expected = _format(loc)
    parent = _format(loc[:-1]) if len(loc) > 1 else "$"
    path = err.field_path
    assert (
        path.startswith(expected)
        or expected.startswith(path)
        or path == parent
        or path.startswith(parent)
    ), f"path {path!r} does not identify {expected!r}"
