"""CVE JSON 5.x record -> VulnerabilityModel (Requirements 2.1-2.10)."""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft7Validator
from jsonschema.exceptions import ValidationError, best_match
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

from cve_sentinel.errors import RuntimeSentinelError
from cve_sentinel.model import (
    AffectedEntry,
    CvssMetric,
    Reference,
    Sourced,
    VersionRange,
    VulnerabilityModel,
    from_canonical_json,
    to_canonical_json,
)

SCHEMA_DIR = Path(__file__).parent / "schema"
_MAIN_SCHEMA = "CVE_Record_Format.json"
_CWE_RE = re.compile(r"\bCWE-\d+\b")
_EN_RE = re.compile(r"^en([-_].*)?$", re.IGNORECASE)
_CVSS_KEYS = (("cvssV3_1", "3.1"), ("cvssV4_0", "4.0"))


class RecordValidationError(RuntimeSentinelError):
    """The record does not conform to the CVE JSON 5.x schema."""

    def __init__(self, field_path: str, message: str) -> None:
        self.field_path = field_path
        self.message = message
        super().__init__(f"Invalid CVE record at '{field_path}': {message}")


# --------------------------------------------------------------------------- schema


def _retrieve(uri: str) -> Resource:
    # The vendored schema refers to siblings as "file:imports/..." / "file:tags/...".
    rel = uri[len("file:"):] if uri.startswith("file:") else uri
    path = (SCHEMA_DIR / rel).resolve()
    if SCHEMA_DIR.resolve() not in path.parents:
        raise ValueError(f"refusing to resolve schema reference outside vendor dir: {uri}")
    return Resource.from_contents(json.loads(path.read_text(encoding="utf-8")), DRAFT7)


@lru_cache(maxsize=1)
def _validator() -> Draft7Validator:
    schema = json.loads((SCHEMA_DIR / _MAIN_SCHEMA).read_text(encoding="utf-8"))
    registry: Registry = Registry(retrieve=_retrieve)  # type: ignore[call-arg]
    return Draft7Validator(schema, registry=registry)


def _format_path(parts: list[Any]) -> str:
    out = ""
    for p in parts:
        out += f"[{p}]" if isinstance(p, int) else (f".{p}" if out else str(p))
    return out or "$"


def _error_path(err: ValidationError) -> str:
    parts = list(err.absolute_path)
    if err.validator == "required" and isinstance(err.instance, dict):
        # Name the missing property so the path identifies the failing field.
        for name in err.validator_value:
            if name not in err.instance:
                parts.append(name)
                break
    return _format_path(parts)


def _validate(record: Any) -> None:
    if not isinstance(record, dict):
        raise RecordValidationError("$", "record must be a JSON object")
    validator = _validator()
    errors = list(validator.iter_errors(record))
    if not errors:
        return
    # The root is a oneOf (Published/Rejected); a oneOf failure hides the real field path.
    # Re-validate against the branch selected by cveMetadata.state to get precise paths.
    state = (record.get("cveMetadata") or {}).get("state") if isinstance(
        record.get("cveMetadata"), dict) else None
    branch = {"PUBLISHED": 0, "REJECTED": 1}.get(state)
    if branch is not None:
        sub = validator.schema["oneOf"][branch]
        errors = list(validator.descend(record, sub)) or errors
    err = best_match(errors) or errors[0]
    raise RecordValidationError(_error_path(err), err.message[:300])


# ------------------------------------------------------------------------ extraction


def _source_of(container: dict[str, Any], default: str) -> str:
    meta = container.get("providerMetadata") or {}
    return meta.get("shortName") or meta.get("orgId") or default


def _descriptions(cna: dict[str, Any], source: str) -> list[Sourced[str]]:
    items = list(cna.get("descriptions") or [])
    items += cna.get("rejectedReasons") or []
    return [
        Sourced[str](value=d["value"], source=source)
        for d in items
        if _EN_RE.match(str(d.get("lang", "")))
    ]


def _affected(container: dict[str, Any], source: str) -> list[AffectedEntry]:
    out: list[AffectedEntry] = []
    for a in container.get("affected") or []:
        versions = [
            VersionRange(
                version=v["version"],
                status=v["status"],
                less_than=v.get("lessThan"),
                less_than_or_equal=v.get("lessThanOrEqual"),
                version_type=v.get("versionType"),
            )
            for v in a.get("versions") or []
        ]
        out.append(
            AffectedEntry(
                vendor=a.get("vendor"),
                product=a.get("product"),
                package_name=a.get("packageName"),
                purl=a.get("packageURL"),
                cpes=list(a.get("cpes") or []),
                versions=versions,
                default_status=a.get("defaultStatus"),
                source=source,
            )
        )
    return out


def _metrics(container: dict[str, Any], source: str) -> list[CvssMetric]:
    out: list[CvssMetric] = []
    for m in container.get("metrics") or []:
        for key, version in _CVSS_KEYS:
            c = m.get(key)
            if c:
                out.append(
                    CvssMetric(
                        version=version,  # type: ignore[arg-type]
                        base_score=float(c["baseScore"]),
                        severity=c["baseSeverity"],
                        vector=c["vectorString"],
                        source=source,
                    )
                )
    return out


def _cwes(container: dict[str, Any], source: str) -> list[Sourced[str]]:
    found: list[str] = []
    for pt in container.get("problemTypes") or []:
        for d in pt.get("descriptions") or []:
            cwe = d.get("cweId")
            if not cwe and str(d.get("type", "")).upper() == "CWE":
                m = _CWE_RE.search(str(d.get("description", "")))
                cwe = m.group(0) if m else None
            if cwe and cwe not in found:
                found.append(cwe)
    return [Sourced[str](value=c, source=source) for c in found]


def _references(cna: dict[str, Any]) -> list[Reference]:
    return [
        Reference(url=r["url"], tags=list(r.get("tags") or []))
        for r in cna.get("references") or []
    ]


def _dedupe(items: list[Any]) -> list[Any]:
    seen: set[str] = set()
    out = []
    for it in items:
        key = it.model_dump_json()
        if key not in seen:
            seen.add(key)
            out.append(it)
    return out


def normalize(record: dict) -> VulnerabilityModel:
    """Validate ``record`` against the CVE 5.x schema and build a VulnerabilityModel.

    Raises RecordValidationError carrying the failing field path.
    """
    _validate(record)
    meta = record["cveMetadata"]
    containers = record.get("containers") or {}
    cna = containers.get("cna") or {}

    descriptions = _descriptions(cna, "cna")
    affected = _affected(cna, "cna")
    metrics = _metrics(cna, "cna")
    cwes = _cwes(cna, "cna")

    for adp in containers.get("adp") or []:
        src = _source_of(adp, "adp")
        affected += _affected(adp, src)
        metrics += _metrics(adp, src)
        cwes += _cwes(adp, src)

    return VulnerabilityModel(
        cve_id=meta["cveId"],
        descriptions=_dedupe(descriptions),
        affected=_dedupe(affected),
        metrics=_dedupe(metrics),
        cwes=_dedupe(cwes),
        references=_dedupe(_references(cna)),
        published=meta.get("datePublished"),
        modified=meta.get("dateUpdated"),
    )


def to_json(model: VulnerabilityModel) -> str:
    """Canonical (sorted-key) JSON for a VulnerabilityModel."""
    return to_canonical_json(model)


def from_json(text: str) -> VulnerabilityModel:
    """Parse JSON produced by :func:`to_json` back into a VulnerabilityModel."""
    return from_canonical_json(VulnerabilityModel, text)
