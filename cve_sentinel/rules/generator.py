"""Rule_Generator (Requirements 14.1-14.5, 14.8, 14.9).

Pure, network-free rendering of detection rules from a Detection Pack and/or the
Affected AST. Identifiers are UUIDv5 over ``CVE|type|name``; bodies never contain
timestamps (the timestamp lives only in metadata) so reruns are reproducible.
"""
from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any

from cve_sentinel.rules.validators import RuleValidationError, validate_rule
from cve_sentinel.packs.schema import DetectionPack, PackRules, RuleEntry
from cve_sentinel.versioning.ast import AffectedAST, PackageNode
from cve_sentinel.versioning.schemes import purl_type

RULE_NAMESPACE = uuid.UUID("6f1f3c52-5b8e-5c0e-9d57-0c5e5e7a11d4")
NO_BEHAVIORAL_NOTICE = "no behavioral rules available"


class RuleFormat(StrEnum):
    SURICATA = "suricata"
    WAF = "waf"
    SIGMA = "sigma"
    OSQUERY = "osquery"
    YARA = "yara"


_EXT = {
    RuleFormat.SURICATA: "rules",
    RuleFormat.WAF: "conf",
    RuleFormat.SIGMA: "yml",
    RuleFormat.OSQUERY: "sql",
    RuleFormat.YARA: "yar",
}
_COMMENT = {
    RuleFormat.SURICATA: "# ",
    RuleFormat.WAF: "# ",
    RuleFormat.SIGMA: "# ",
    RuleFormat.OSQUERY: "-- ",
    RuleFormat.YARA: "// ",
}


@dataclass(frozen=True)
class GeneratedRule:
    rule_id: str
    cve_id: str
    rule_type: RuleFormat
    name: str
    variant: str  # "alert" | "block"
    body: str  # deterministic; no timestamp
    content_hash: str
    metadata: dict[str, str] = field(default_factory=dict)
    false_positives: str = ""
    description: str = ""

    @property
    def filename(self) -> str:
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", self.name).strip("_") or "rule"
        return f"{self.cve_id}_{safe}.{_EXT[self.rule_type]}"

    def render(self) -> str:
        """Body preceded by a comment header carrying the metadata (incl. timestamp)."""
        c = _COMMENT[self.rule_type]
        lines = [f"{c}{k}: {v}" for k, v in sorted(self.metadata.items())]
        if self.false_positives:
            lines.append(f"{c}false_positives: {self.false_positives}")
        return "\n".join([*lines, self.body]) + "\n"


@dataclass(frozen=True)
class GenerationResult:
    rules: list[GeneratedRule]
    notices: list[str] = field(default_factory=list)


def rule_id(cve_id: str, rule_type: str, rule_name: str) -> str:
    """Stable identifier: uuid5(NAMESPACE, f"{cve_id}|{type}|{name}")."""
    return str(uuid.uuid5(RULE_NAMESPACE, f"{cve_id}|{RuleFormat(rule_type).value}|{rule_name}"))


def content_hash(body: str) -> str:
    return hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]


def _apply_variant(fmt: RuleFormat, body: str, variant: str) -> str:
    """Alert vs block rendering of an entry body."""
    if fmt is RuleFormat.SURICATA:
        want = "drop" if variant == "block" else "alert"
        return re.sub(r"^(\s*)(alert|drop|reject)\b", rf"\1{want}", body, count=1)
    if fmt is RuleFormat.WAF:
        want = "deny" if variant == "block" else "pass"
        if variant == "block":
            return re.sub(r"\b(pass|log)\b(?=[^\"']*$)", want, body, count=1) if re.search(
                r"\bactions?:", body) else body
        return body
    return body


def _make(cve_id: str, pack_version: str, now: datetime, fmt: RuleFormat, name: str,
          variant: str, body: str, description: str, false_positives: str,
          reference: str, source: str) -> GeneratedRule:
    rname = name if variant == "alert" else f"{name}:{variant}"
    rid = rule_id(cve_id, fmt.value, rname)
    meta = {
        "cve_id": cve_id,
        "generated": now.isoformat(),
        "pack_version": pack_version,
        "rule_id": rid,
        "rule_name": rname,
        "source": source,
        "variant": variant,
    }
    if reference:
        meta["reference"] = reference
    if description:
        meta["description"] = " ".join(description.split())
    return GeneratedRule(rid, cve_id, fmt, rname, variant, body, content_hash(body), meta,
                         " ".join(false_positives.split()), description)


def _from_pack(cve_id: str, pack: DetectionPack, formats: set[RuleFormat],
               now: datetime) -> list[GeneratedRule]:
    out: list[GeneratedRule] = []
    for fmt in sorted(formats):
        entries: list[RuleEntry] = getattr(pack.rules, fmt.value)
        for e in sorted(entries, key=lambda x: (x.name, x.variant or "")):
            variant = e.variant or "alert"
            out.append(_make(
                cve_id, pack.version, now, fmt, e.name, variant,
                _apply_variant(fmt, e.body.rstrip("\n"), variant),
                e.description,
                e.false_positives or "Review matches in context; no pack-specific false-positive notes.",
                e.reference, f"pack:{pack.name}",
            ))
    return out


# -- AST version-check fallback (14.4) --------------------------------------

def _san(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", s)


def _yara_str(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _sql_str(s: str) -> str:
    return s.replace("'", "''")


def _node_key(node: PackageNode) -> str:
    return node.label()


def _yara_for_node(cve_id: str, node: PackageNode) -> tuple[str, str] | None:
    vals = sorted({f.value for f in node.fingerprints})
    if not vals:
        n = node.identity.name
        if not n:
            return None
        vals = [n]
    name = f"{_san(cve_id)}_{_san(_node_key(node))}_version_check"
    strs = "\n".join(f'        $s{i} = "{_yara_str(v)}" ascii wide' for i, v in enumerate(vals))
    constraints = "; ".join(sorted(c.describe() for c in node.constraints)) or "*"
    body = (
        f"rule {name}\n{{\n    meta:\n"
        f'        cve = "{cve_id}"\n'
        f'        package = "{_yara_str(_node_key(node))}"\n'
        f'        affected = "{_yara_str(constraints)}"\n'
        f"    strings:\n{strs}\n    condition:\n        any of them\n}}"
    )
    return name, body


_OSQUERY_TABLES = {
    "deb": "deb_packages", "rpm": "rpm_packages", "pypi": "python_packages",
    "npm": "npm_packages", "gem": "gem_packages", "apk": "apk_packages" ,
}


def _osquery_for_node(cve_id: str, node: PackageNode) -> tuple[str, str] | None:
    i = node.identity
    pkg = i.name or (i.purl.split("/")[-1].split("@")[0] if i.purl else None)
    if not pkg:
        return None
    table = _OSQUERY_TABLES.get(purl_type(i.purl), "programs") if i.purl else "programs"
    constraints = "; ".join(sorted(c.describe() for c in node.constraints)) or "*"
    name = f"{_san(cve_id)}_{_san(_node_key(node))}_version_check"
    body = (
        f"-- {cve_id}: affected {pkg} versions: {constraints}\n"
        f"SELECT name, version FROM {table} WHERE name = '{_sql_str(pkg)}';"
    )
    return name, body


def _from_ast(cve_id: str, ast: AffectedAST | None, formats: set[RuleFormat],
              now: datetime) -> list[GeneratedRule]:
    out: list[GeneratedRule] = []
    if ast is None:
        return out
    nodes = sorted(ast.nodes, key=_node_key)
    for fmt, fn in ((RuleFormat.OSQUERY, _osquery_for_node), (RuleFormat.YARA, _yara_for_node)):
        if fmt not in formats:
            continue
        for node in nodes:
            res = fn(cve_id, node)
            if res:
                name, body = res
                out.append(_make(cve_id, "none", now, fmt, name, "alert", body,
                                 f"Version check for {_node_key(node)}",
                                 "Presence of the package/string does not imply an affected version.",
                                 "", "ast"))
    return out


def _pack_has_rules(rules: PackRules) -> bool:
    return any(getattr(rules, f.value) for f in RuleFormat)


def generate_with_notices(cve_id: str, pack: DetectionPack | None, ast: AffectedAST | None,
                          formats: set[RuleFormat] | None, now: datetime) -> GenerationResult:
    fmts = set(formats) if formats else set(RuleFormat)
    if pack is not None and _pack_has_rules(pack.rules):
        return GenerationResult(_from_pack(cve_id, pack, fmts, now))
    rules = _from_ast(cve_id, ast, fmts, now)
    return GenerationResult(rules, [f"{cve_id}: {NO_BEHAVIORAL_NOTICE}"])


def generate(cve_id: str, pack: DetectionPack | None, ast: AffectedAST | None,
             formats: set[RuleFormat] | None, now: datetime) -> list[GeneratedRule]:
    """Generate rules; ``formats`` of None/empty means all formats."""
    return generate_with_notices(cve_id, pack, ast, formats, now).rules


@dataclass(frozen=True)
class RuleValidationFailure:
    rule_id: str
    rule_name: str
    rule_type: RuleFormat
    error: str  # "line N: reason; ..."

    def warning(self) -> str:
        return (f"rule {self.rule_id} ({self.rule_type.value}:{self.rule_name}) "
                f"failed validation: {self.error}")


@dataclass(frozen=True)
class ValidatedGeneration:
    rules: list[GeneratedRule]  # rules kept (all, or only the valid ones)
    failures: list[RuleValidationFailure] = field(default_factory=list)
    notices: list[str] = field(default_factory=list)  # includes one warning per failure

    def errors(self) -> list[RuleValidationError]:
        """Failures as ``RuleValidationError`` objects (not raised) for CLI exit-code 3 mapping."""
        return [RuleValidationError(f.rule_id, f.error) for f in self.failures]


def validate_generated(result: GenerationResult, *, exclude_invalid: bool = True
                       ) -> ValidatedGeneration:
    """Validate every generated rule (Req 14.6); never raises (Req 14.7).

    Invalid rules are excluded (default) or kept and flagged; each yields a warning
    notice carrying the rule identifier and the validation error.
    """
    kept: list[GeneratedRule] = []
    failures: list[RuleValidationFailure] = []
    for r in result.rules:
        res = validate_rule(r.rule_type.value, r.body)
        if res.ok:
            kept.append(r)
            continue
        failures.append(RuleValidationFailure(r.rule_id, r.name, r.rule_type, res.summary()))
        if not exclude_invalid:
            kept.append(r)
    notices = [*result.notices, *(f.warning() for f in failures)]
    return ValidatedGeneration(kept, failures, notices)


def generate_validated(cve_id: str, pack: DetectionPack | None, ast: AffectedAST | None,
                       formats: set[RuleFormat] | None, now: datetime, *,
                       validate: bool = True, exclude_invalid: bool = True
                       ) -> ValidatedGeneration:
    """``generate_with_notices`` plus the optional validation step."""
    res = generate_with_notices(cve_id, pack, ast, formats, now)
    if not validate:
        return ValidatedGeneration(res.rules, [], list(res.notices))
    return validate_generated(res, exclude_invalid=exclude_invalid)


def rules_to_files(rules: list[GeneratedRule]) -> dict[str, str]:
    """Map filename -> rendered content, grouping rules of one type/CVE per file name."""
    files: dict[str, Any] = {}
    for r in rules:
        files[r.filename] = r.render()
    return files
