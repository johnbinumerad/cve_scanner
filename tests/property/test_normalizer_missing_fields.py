"""Property test for the Normalizer's tolerance of missing optional fields.

# Feature: cve-sentinel, Property 8: Normalizer tolerates missing optional fields

**Validates: Requirements 2.1, 2.2, 2.3, 2.4, 2.5, 2.6**

For PUBLISHED records the schema requires ``affected``, ``descriptions`` and
``references`` on the CNA container, so those are always generated; only truly
optional fields (metrics, problemTypes, ADP, dates, per-entry versions/cpes, ...)
are omitted at random.
"""
from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from cve_sentinel.normalize.normalizer import normalize

_text = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789-_", min_size=1, max_size=12)
_ver = st.from_regex(r"[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}", fullmatch=True)
_provider = {"orgId": "9a959283-ebdb-4e5d-9dd0-1e1b9b9f2f6b", "shortName": "test"}


@st.composite
def _affected_entry(draw: st.DrawFn) -> dict:
    entry: dict = {"vendor": draw(_text), "product": draw(_text)}
    if draw(st.booleans()):
        entry["defaultStatus"] = draw(st.sampled_from(["affected", "unaffected", "unknown"]))
    if draw(st.booleans()):
        entry["cpes"] = [f"cpe:2.3:a:{draw(_text)}:{draw(_text)}:*:*:*:*:*:*:*:*"]
    if draw(st.booleans()):
        v: dict = {"version": draw(_ver), "status": "affected", "versionType": "semver"}
        if draw(st.booleans()):
            v["lessThan"] = draw(_ver)
        entry["versions"] = [v]
    # Schema: an affected entry needs at least one of versions / defaultStatus.
    if "versions" not in entry and "defaultStatus" not in entry:
        entry["defaultStatus"] = "unknown"
    return entry


_metric = st.fixed_dictionaries(
    {
        "cvssV3_1": st.just(
            {
                "version": "3.1",
                "baseScore": 9.8,
                "baseSeverity": "CRITICAL",
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            }
        )
    }
)
_problem_types = st.just(
    [{"descriptions": [{"type": "CWE", "cweId": "CWE-79", "lang": "en", "description": "XSS"}]}]
)


@st.composite
def _records(draw: st.DrawFn) -> tuple[dict, dict[str, bool]]:
    """Return (record, which optional fields were included)."""
    cna: dict = {
        "providerMetadata": dict(_provider),
        "affected": draw(st.lists(_affected_entry(), min_size=1, max_size=3)),
        "descriptions": [{"lang": "en", "value": draw(_text)}],
        "references": [{"url": f"https://example.com/{draw(_text)}"}],
    }
    present = {
        "metrics": draw(st.booleans()),
        "problemTypes": draw(st.booleans()),
        "adp": draw(st.booleans()),
        "datePublished": draw(st.booleans()),
        "dateUpdated": draw(st.booleans()),
        "title": draw(st.booleans()),
    }
    if present["metrics"]:
        cna["metrics"] = [draw(_metric)]
    if present["problemTypes"]:
        cna["problemTypes"] = draw(_problem_types)
    if present["title"]:
        cna["title"] = draw(_text)

    meta: dict = {
        "cveId": f"CVE-{draw(st.integers(1999, 2030))}-{draw(st.integers(1000, 9999999))}",
        "assignerOrgId": _provider["orgId"],
        "state": "PUBLISHED",
    }
    if present["datePublished"]:
        meta["datePublished"] = "2024-01-02T03:04:05.000Z"
    if present["dateUpdated"]:
        meta["dateUpdated"] = "2024-02-03T04:05:06.000Z"

    containers: dict = {"cna": cna}
    if present["adp"]:
        adp: dict = {"providerMetadata": {"orgId": _provider["orgId"], "shortName": "CISA-ADP"}}
        # Schema requires an ADP container to carry at least one section besides
        # providerMetadata; choose which one(s) at random.
        sections = draw(st.sets(st.sampled_from(["metrics", "title"]), min_size=1))
        if "metrics" in sections:
            adp["metrics"] = [draw(_metric)]
        if "title" in sections:
            adp["title"] = draw(_text)
        containers["adp"] = [adp]

    record = {
        "dataType": "CVE_RECORD",
        "dataVersion": "5.1",
        "cveMetadata": meta,
        "containers": containers,
    }
    return record, present


@settings(max_examples=100, deadline=None)
@given(_records())
def test_normalizer_tolerates_missing_optional_fields(case: tuple[dict, dict[str, bool]]) -> None:
    # Feature: cve-sentinel, Property 8: Normalizer tolerates missing optional fields
    record, present = case
    model = normalize(record)

    assert model.cve_id == record["cveMetadata"]["cveId"]
    # Required-on-CNA fields are always populated.
    assert model.descriptions and model.references and model.affected

    cna = record["containers"]["cna"]
    adp_has_metrics = any("metrics" in a for a in record["containers"].get("adp", []))

    if not present["metrics"] and not adp_has_metrics:
        assert model.metrics == []
    if not present["problemTypes"]:
        assert model.cwes == []
    if not present["datePublished"]:
        assert model.published is None
    if not present["dateUpdated"]:
        assert model.modified is None
    # Entries are de-duplicated, so compare aggregates rather than zipping by index.
    if not any("versions" in a for a in cna["affected"]):
        assert all(e.versions == [] for e in model.affected)
    if not any("cpes" in a for a in cna["affected"]):
        assert all(e.cpes == [] for e in model.affected)
