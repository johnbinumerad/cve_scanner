"""Property test for ADP merge provenance in the Normalizer.

Feature: cve-sentinel, Property 10: ADP merge preserves value provenance
Validates: Requirements 2.8
"""
from __future__ import annotations

from hypothesis import given, settings, strategies as st

from cve_sentinel.normalize.normalizer import normalize

_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
_UUID = "{:08x}-0000-4000-8000-000000000000"

def _score(idx: int, n: int) -> float:
    """Unique per (container, n) and within the HIGH band (7.0-8.9) the schema checks."""
    return 7.0 + idx * 0.5 + n * 0.1


_short_names = st.from_regex(r"[A-Za-z][A-Za-z0-9_-]{1,11}", fullmatch=True).filter(
    lambda s: s.lower() != "cna"
)


@st.composite
def _container_spec(draw):
    """Counts of values to place in one container."""
    return {
        "n_affected": draw(st.integers(0, 3)),
        "n_metrics": draw(st.integers(0, 2)),
        "n_cwes": draw(st.integers(0, 3)),
        "use_short_name": draw(st.booleans()),
    }


def _build_container(idx: int, spec: dict) -> dict:
    """Container ``idx`` gets values uniquely marked by idx so the origin is checkable."""
    container = {
        "affected": [
            {
                "vendor": f"v{idx}",
                "product": f"p{idx}-{n}",
                "defaultStatus": "unaffected",
                "versions": [{"version": "1.0", "status": "affected"}],
            }
            for n in range(spec["n_affected"])
        ],
        "metrics": [
            {
                "cvssV3_1": {
                    "version": "3.1",
                    "vectorString": _VECTOR,
                    "baseScore": _score(idx, n),
                    "baseSeverity": "HIGH",
                }
            }
            for n in range(spec["n_metrics"])
        ],
        "problemTypes": [
            {
                "descriptions": [
                    {"lang": "en", "description": f"CWE-{idx * 100 + n + 1}",
                     "cweId": f"CWE-{idx * 100 + n + 1}", "type": "CWE"}
                    for n in range(spec["n_cwes"])
                ]
            }
        ]
        if spec["n_cwes"]
        else [],
    }
    # The schema rejects empty arrays, so omit empty keys.
    return {k: v for k, v in container.items() if v}


@st.composite
def _records(draw):
    cna_spec = draw(_container_spec())
    cna_spec["n_affected"] = max(1, cna_spec["n_affected"])  # required by the schema
    n_adp = draw(st.integers(1, 3))
    adp_specs = [draw(_container_spec()) for _ in range(n_adp)]
    for s in adp_specs:  # the schema needs an ADP to carry at least one content property
        if not (s["n_affected"] or s["n_metrics"] or s["n_cwes"]):
            s["n_metrics"] = 1
    names = draw(st.lists(_short_names, min_size=n_adp, max_size=n_adp,
                          unique_by=str.lower))

    cna = _build_container(0, cna_spec)
    cna.update(
        providerMetadata={"orgId": _UUID.format(0)},
        descriptions=[{"lang": "en", "value": "desc"}],
        references=[{"url": "https://example.com/x"}],
    )
    adps, expected_sources = [], {0: "cna"}
    for i, (spec, name) in enumerate(zip(adp_specs, names), start=1):
        meta = {"orgId": _UUID.format(i)}
        if spec["use_short_name"]:
            meta["shortName"] = name
        expected_sources[i] = name if spec["use_short_name"] else meta["orgId"]
        adps.append({"providerMetadata": meta, **_build_container(i, spec)})

    record = {
        "dataType": "CVE_RECORD",
        "dataVersion": "5.1",
        "cveMetadata": {
            "cveId": "CVE-2024-0001",
            "assignerOrgId": _UUID.format(0),
            "state": "PUBLISHED",
        },
        "containers": {"cna": cna, "adp": adps},
    }
    specs = [cna_spec] + adp_specs
    return record, specs, expected_sources


# Feature: cve-sentinel, Property 10: ADP merge preserves value provenance
@settings(max_examples=100, deadline=None)
@given(_records())
def test_adp_merge_preserves_value_provenance(data):
    record, specs, sources = data
    model = normalize(record)

    for idx, spec in enumerate(specs):
        src = sources[idx]
        got_products = {a.product for a in model.affected if a.source == src}
        assert got_products == {f"p{idx}-{n}" for n in range(spec["n_affected"])}
        got_scores = {m.base_score for m in model.metrics if m.source == src}
        assert got_scores == {_score(idx, n) for n in range(spec["n_metrics"])}
        got_cwes = {c.value for c in model.cwes if c.source == src}
        assert got_cwes == {f"CWE-{idx * 100 + n + 1}" for n in range(spec["n_cwes"])}

    # No value carries a tag from outside the set of containers.
    allowed = set(sources.values())
    assert {a.source for a in model.affected} <= allowed
    assert {m.source for m in model.metrics} <= allowed
    assert {c.source for c in model.cwes} <= allowed
