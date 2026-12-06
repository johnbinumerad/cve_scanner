"""SARIF 2.1.0 reporter (Req 19.1, 19.4).

``to_sarif`` maps a ScanResult to a single SARIF run: the CVE id is the rule
id, each Finding is a result, and remediation/provenance ride in property
bags. All strings are secret-redacted, and the output is validated offline
against a vendored minimal subset of the SARIF 2.1.0 schema.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

import jsonschema

from cve_sentinel.model.findings import Finding, ScanResult
from cve_sentinel.report.json_report import _scrub
from cve_sentinel.scan.redactor import Redactor

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_NAME = "CVE_Sentinel"

_SEVERITY_LEVEL = {"critical": "error", "high": "error", "medium": "warning",
                   "low": "note", "none": "note"}

# Minimal offline subset of the OASIS SARIF 2.1.0 schema: it pins the
# required structure (version, runs, tool.driver, rules, results, locations).
SARIF_MINIMAL_SCHEMA: dict[str, Any] = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "type": "object",
    "required": ["version", "runs"],
    "properties": {
        "$schema": {"type": "string"},
        "version": {"const": SARIF_VERSION},
        "runs": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "required": ["tool"],
                "properties": {
                    "tool": {
                        "type": "object",
                        "required": ["driver"],
                        "properties": {
                            "driver": {
                                "type": "object",
                                "required": ["name"],
                                "properties": {
                                    "name": {"type": "string"},
                                    "version": {"type": "string"},
                                    "rules": {
                                        "type": "array",
                                        "items": {
                                            "type": "object",
                                            "required": ["id"],
                                            "properties": {
                                                "id": {"type": "string"},
                                                "name": {"type": "string"},
                                                "shortDescription": {"$ref": "#/definitions/message"},
                                                "properties": {"type": "object"},
                                            },
                                        },
                                    },
                                },
                            }
                        },
                    },
                    "results": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["message"],
                            "properties": {
                                "ruleId": {"type": "string"},
                                "ruleIndex": {"type": "integer", "minimum": -1},
                                "level": {"enum": ["none", "note", "warning", "error"]},
                                "message": {"$ref": "#/definitions/message"},
                                "locations": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "properties": {
                                            "physicalLocation": {
                                                "type": "object",
                                                "properties": {
                                                    "artifactLocation": {
                                                        "type": "object",
                                                        "properties": {"uri": {"type": "string"}},
                                                    }
                                                },
                                            },
                                            "logicalLocations": {
                                                "type": "array",
                                                "items": {
                                                    "type": "object",
                                                    "properties": {"name": {"type": "string"}},
                                                },
                                            },
                                        },
                                    },
                                },
                                "properties": {"type": "object"},
                            },
                        },
                    },
                    "properties": {"type": "object"},
                },
            },
        },
    },
    "definitions": {
        "message": {
            "type": "object",
            "required": ["text"],
            "properties": {"text": {"type": "string"}},
        }
    },
}


class SarifValidationError(ValueError):
    """The generated SARIF document does not conform to the SARIF 2.1.0 structure."""


def validate_sarif(doc: dict[str, Any]) -> None:
    """Validate ``doc`` against the vendored SARIF 2.1.0 schema subset."""
    try:
        jsonschema.validate(doc, SARIF_MINIMAL_SCHEMA)
    except jsonschema.ValidationError as exc:
        path = "/".join(str(p) for p in exc.absolute_path)
        raise SarifValidationError(f"invalid SARIF at '{path}': {exc.message}") from exc


def level_for(finding: Finding, cvss_score: float | None = None,
              severity: str | None = None) -> str:
    """SARIF level from CVSS score or severity; indeterminate never exceeds 'warning'."""
    level = "error"  # an affected finding with no severity data is treated as serious
    if cvss_score is not None:
        level = "error" if cvss_score >= 7.0 else "warning" if cvss_score >= 4.0 else "note"
    elif severity is not None:
        level = _SEVERITY_LEVEL.get(severity.strip().lower(), "warning")
    if finding.status == "indeterminate" and level == "error":
        level = "warning"
    return level


def _location(finding: Finding) -> dict[str, Any]:
    return {
        "physicalLocation": {"artifactLocation": {"uri": finding.location}},
        "logicalLocations": [{"name": finding.target_id}],
    }


def _result(finding: Finding, cve_id: str, level: str) -> dict[str, Any]:
    props: dict[str, Any] = {
        "targetId": finding.target_id,
        "itemName": finding.item_name,
        "detectedVersion": finding.detected_version,
        "status": finding.status,
        "evidence": dict(finding.evidence),
    }
    if finding.constraint is not None:
        props["constraint"] = finding.constraint.model_dump(mode="json")
    rem = finding.remediation
    if rem is not None:
        props["remediation"] = {
            "fixAvailable": rem.fix_available,
            "upgradeCommands": list(rem.upgrade_commands),
            "mitigations": [m.model_dump(mode="json") for m in rem.mitigations],
            "notes": list(rem.notes),
        }
    verdict = "affected by" if finding.status == "affected" else "possibly affected by"
    return {
        "ruleId": cve_id,
        "ruleIndex": 0,
        "level": level,
        "message": {"text": f"{finding.item_name} {finding.detected_version} is {verdict} {cve_id}"},
        "locations": [_location(finding)],
        "properties": props,
    }


def to_sarif(result: ScanResult, secrets: Iterable[str] = (), *,
             cvss_score: float | None = None, severity: str | None = None) -> dict[str, Any]:
    """Build a redacted, schema-validated SARIF 2.1.0 document for ``result``."""
    rule_props: dict[str, Any] = {
        "retrievedAt": result.retrieved_at.isoformat(),
        "stale": result.stale,
        "valueSources": dict(result.value_sources),
    }
    if result.pack is not None:
        rule_props["pack"] = {"name": result.pack.name, "version": result.pack.version}
    if cvss_score is not None:
        rule_props["cvssScore"] = cvss_score
    if severity is not None:
        rule_props["severity"] = severity
    run: dict[str, Any] = {
        "tool": {"driver": {
            "name": TOOL_NAME,
            "rules": [{
                "id": result.cve_id,
                "name": result.cve_id,
                "shortDescription": {"text": f"Exposure to {result.cve_id}"},
                "properties": rule_props,
            }],
        }},
        "results": [_result(f, result.cve_id, level_for(f, cvss_score, severity))
                    for f in result.findings],
        "properties": {
            "targets": [t.model_dump(mode="json") for t in result.targets],
            "warnings": list(result.warnings),
        },
    }
    doc = _scrub({"$schema": SARIF_SCHEMA_URI, "version": SARIF_VERSION, "runs": [run]},
                 Redactor(secrets))
    validate_sarif(doc)
    return doc
