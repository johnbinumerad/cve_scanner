"""Unit tests for the Normalizer (Requirements 2.1-2.10)."""
from __future__ import annotations

import copy

import pytest

from cve_sentinel.normalize import RecordValidationError, from_json, normalize, to_json

PROVIDER = {"orgId": "00000000-0000-4000-8000-000000000001", "shortName": "ex"}


def make_record() -> dict:
    return {
        "dataVersion": "5.1",
        "dataType": "CVE_RECORD",
        "cveMetadata": {
            "cveId": "CVE-2024-12345",
            "assignerOrgId": "00000000-0000-4000-8000-000000000001",
            "state": "PUBLISHED",
            "datePublished": "2024-05-01T10:00:00.000Z",
            "dateUpdated": "2024-05-02T10:00:00.000Z",
        },
        "containers": {
            "cna": {
                "providerMetadata": PROVIDER,
                "affected": [{
                    "vendor": "acme", "product": "widget",
                    "packageName": "widget", "packageURL": "pkg:npm/widget",
                    "cpes": ["cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"],
                    "defaultStatus": "unaffected",
                    "versions": [
                        {"version": "1.0", "status": "affected", "lessThan": "1.5",
                         "versionType": "semver"},
                        {"version": "1.5", "status": "unaffected"},
                    ],
                }],
                "descriptions": [
                    {"lang": "en", "value": "English text"},
                    {"lang": "es", "value": "Texto"},
                    {"lang": "en-US", "value": "US text"},
                ],
                "metrics": [
                    {"cvssV3_1": {"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL",
                                  "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
                    {"cvssV4_0": {"version": "4.0", "baseScore": 8.7, "baseSeverity": "HIGH",
                                  "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"}},
                ],
                "problemTypes": [{"descriptions": [
                    {"lang": "en", "description": "CWE-787 OOB write", "cweId": "CWE-787",
                     "type": "CWE"}]}],
                "references": [{"url": "https://example.com/a", "tags": ["vendor-advisory"]},
                               {"url": "https://example.com/b"}],
            },
            "adp": [{
                "providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000002",
                                     "shortName": "CISA-ADP"},
                "affected": [{"vendor": "acme", "product": "widget-extra",
                              "versions": [{"version": "2.0", "status": "affected"}]}],
                "metrics": [{"cvssV3_1": {"version": "3.1", "baseScore": 7.5,
                                          "baseSeverity": "HIGH",
                                          "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}}],
                "problemTypes": [{"descriptions": [
                    {"lang": "en", "description": "CWE-20", "cweId": "CWE-20", "type": "CWE"}]}],
            }],
        },
    }


def test_extracts_cna_fields():
    m = normalize(make_record())
    assert m.cve_id == "CVE-2024-12345"
    a = m.affected[0]
    assert (a.vendor, a.product, a.package_name, a.purl) == ("acme", "widget", "widget", "pkg:npm/widget")
    assert a.cpes and a.source == "cna" and a.default_status == "unaffected"
    assert a.versions[0].less_than == "1.5" and a.versions[0].version_type == "semver"
    assert a.versions[1].status == "unaffected"
    assert [d.value for d in m.descriptions] == ["English text", "US text"]
    cna_metrics = [x for x in m.metrics if x.source == "cna"]
    assert {(x.version, x.base_score, x.severity) for x in cna_metrics} == {
        ("3.1", 9.8, "CRITICAL"), ("4.0", 8.7, "HIGH")}
    assert cna_metrics[0].vector.startswith("CVSS:")
    assert ("CWE-787", "cna") in [(c.value, c.source) for c in m.cwes]
    assert [(r.url, r.tags) for r in m.references] == [
        ("https://example.com/a", ["vendor-advisory"]), ("https://example.com/b", [])]
    assert m.published is not None and m.modified is not None


def test_adp_merge_tags_sources():
    m = normalize(make_record())
    assert [(a.product, a.source) for a in m.affected] == [("widget", "cna"), ("widget-extra", "CISA-ADP")]
    assert sorted((x.base_score, x.source) for x in m.metrics if x.version == "3.1") == [
        (7.5, "CISA-ADP"), (9.8, "cna")]
    assert [(c.value, c.source) for c in m.cwes] == [("CWE-787", "cna"), ("CWE-20", "CISA-ADP")]


def test_adp_source_falls_back_to_org_id():
    rec = make_record()
    del rec["containers"]["adp"][0]["providerMetadata"]["shortName"]
    m = normalize(rec)
    assert m.affected[-1].source == "00000000-0000-4000-8000-000000000002"


@pytest.mark.parametrize("field", ["metrics", "problemTypes"])
def test_missing_optional_fields_become_empty(field):
    rec = make_record()
    del rec["containers"]["cna"][field]
    rec["containers"].pop("adp")
    m = normalize(rec)
    attr = {"metrics": "metrics", "problemTypes": "cwes"}[field]
    assert getattr(m, attr) == []


def test_schema_required_fields_cannot_be_omitted_from_published_cna():
    # The CVE 5.x schema itself requires these on a PUBLISHED CNA container.
    for field in ("affected", "descriptions", "references"):
        rec = make_record()
        del rec["containers"]["cna"][field]
        with pytest.raises(RecordValidationError) as ei:
            normalize(rec)
        assert ei.value.field_path == f"containers.cna.{field}"


def test_minimal_record_and_no_dates():
    rec = make_record()
    rec["containers"] = {"cna": {
        "providerMetadata": PROVIDER,
        "affected": [{"vendor": "n/a", "product": "n/a", "versions": [{"version": "1", "status": "affected"}]}],
        "descriptions": [{"lang": "en", "value": "x"}],
        "references": [{"url": "https://example.com"}]}}
    del rec["cveMetadata"]["datePublished"]
    del rec["cveMetadata"]["dateUpdated"]
    m = normalize(rec)
    assert m.metrics == [] and m.cwes == [] and m.published is None


def test_invalid_record_reports_field_path():
    rec = make_record()
    rec["containers"]["cna"]["affected"][0]["vendor"] = 5
    with pytest.raises(RecordValidationError) as ei:
        normalize(rec)
    assert ei.value.field_path == "containers.cna.affected[0].vendor"
    assert "containers.cna.affected[0].vendor" in str(ei.value)


def test_invalid_value_reports_field_path():
    rec = make_record()
    rec["cveMetadata"]["cveId"] = "not-a-cve"
    with pytest.raises(RecordValidationError) as ei:
        normalize(rec)
    assert ei.value.field_path == "cveMetadata.cveId"


def test_non_object_record_rejected():
    with pytest.raises(RecordValidationError):
        normalize([])  # type: ignore[arg-type]


def test_rejected_record_normalizes():
    rec = {
        "dataVersion": "5.1", "dataType": "CVE_RECORD",
        "cveMetadata": {"cveId": "CVE-2024-99999", "assignerOrgId": PROVIDER["orgId"],
                        "state": "REJECTED"},
        "containers": {"cna": {"providerMetadata": PROVIDER,
                               "rejectedReasons": [{"lang": "en", "value": "duplicate"}]}},
    }
    m = normalize(rec)
    assert m.affected == [] and [d.value for d in m.descriptions] == ["duplicate"]


def test_json_round_trip_is_canonical():
    m = normalize(make_record())
    text = to_json(m)
    assert text == to_json(from_json(text))
    assert from_json(text) == m
    # sorted keys
    assert text.index('"affected"') < text.index('"cve_id"') < text.index('"references"')


def test_normalize_does_not_mutate_input():
    rec = make_record()
    before = copy.deepcopy(rec)
    normalize(rec)
    assert rec == before
