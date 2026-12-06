"""Remediation_Engine (Requirements 18.1-18.9).

Pure and offline: produces text only. Nothing here executes a command or
touches a target (Req 18.8).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from cve_sentinel.model.findings import Finding, Mitigation, Remediation
from cve_sentinel.versioning.ast import AffectedAST, PackageNode
from cve_sentinel.versioning.base import Unparseable
from cve_sentinel.versioning.schemes import compare, select_scheme

from .ecosystems import upgrade_command
from .mitigations import convert_mitigations

__all__ = ["TargetContext", "remediate", "select_fixed_version"]


@dataclass(frozen=True)
class TargetContext:
    """What is known about the Target a Finding came from."""

    package_manager: str | None = None  # npm, yarn, pip, poetry, apt, yum, dotnet
    ecosystem: str | None = None  # purl type override, e.g. "npm", "pypi"
    serves_http: bool | None = None  # None = unknown (HTTP mitigations included)


def _get(obj: Any, name: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _components(version: str) -> list[str]:
    return [p for p in re.split(r"[.\-+_~]", version.strip().lstrip("vV")) if p != ""]


def _on_line(version: str, line: str) -> bool:
    """True when ``version`` belongs to release line ``line`` (dotted prefix)."""
    v, ln = _components(version), _components(line)
    return bool(ln) and v[: len(ln)] == ln


def _same_line(a: str, b: str) -> bool:
    """Same release line = same major.minor (or same major when only one part)."""
    ca, cb = _components(a), _components(b)
    if not ca or not cb:
        return False
    n = 2 if len(ca) > 1 and len(cb) > 1 else 1
    return ca[:n] == cb[:n]


def _nodes_for(ast: AffectedAST | None, item_name: str) -> list[PackageNode]:
    if ast is None:
        return []
    name = item_name.lower()
    matched = []
    for n in ast.nodes:
        i = n.identity
        names = {(i.name or "").lower()}
        if i.purl:
            names.add(i.purl.split("?")[0].split("@")[0].rsplit("/", 1)[-1].lower())
        if name in names:
            matched.append(n)
    return matched or list(ast.nodes)


def _is_after(scheme: str, fixed: str, detected: str) -> bool:
    """fixed > detected; unparseable detected versions count as 'after' (conservative)."""
    res = compare(scheme, fixed, detected)
    return True if isinstance(res, Unparseable) else res > 0


def select_fixed_version(
    finding: Finding,
    ast: AffectedAST | None,
    pack: Any | None,
    ecosystem: str | None = None,
) -> str | None:
    """Pack per release line, else minimal unaffected on the same line, else None."""
    detected = finding.detected_version
    scheme = select_scheme(ecosystem).name

    # 1. Pack-specified fixed versions per release line (most specific line wins).
    pack_fixed = _get(_get(pack, "remediation"), "fixed_versions", []) or []
    on_line = [f for f in pack_fixed if _on_line(detected, _get(f, "line", ""))]
    if on_line:
        best = max(on_line, key=lambda f: len(_components(_get(f, "line"))))
        return _get(best, "version")

    # 2. Minimal fixed version from the AST on the same release line.
    candidates: list[tuple[str, str]] = []
    for node in _nodes_for(ast, finding.item_name):
        node_scheme = node.constraints[0].scheme if node.constraints else scheme
        for fv in node.fixed_versions:
            if _same_line(fv, detected) and _is_after(node_scheme, fv, detected):
                candidates.append((fv, node_scheme))
    if not candidates:
        return None
    best_v, best_s = candidates[0]
    for fv, sch in candidates[1:]:
        res = compare(sch, fv, best_v)
        if not isinstance(res, Unparseable) and res < 0:
            best_v, best_s = fv, sch
    return best_v


def _ecosystem(finding: Finding, ast: AffectedAST | None, ctx: TargetContext) -> str | None:
    if ctx.ecosystem:
        return ctx.ecosystem
    for n in _nodes_for(ast, finding.item_name):
        if n.identity.ecosystem:
            return n.identity.ecosystem
    return None


def remediate(
    finding: Finding,
    ast: AffectedAST | None,
    pack: Any | None,
    target_ctx: TargetContext | None = None,
) -> Remediation:
    """Compute the Remediation for one Finding (text only, never executed)."""
    ctx = target_ctx or TargetContext()
    pack_rem = _get(pack, "remediation")
    ecosystem = _ecosystem(finding, ast, ctx)
    mitigations: list[Mitigation] = convert_mitigations(
        _get(pack_rem, "mitigations", []) or [], serves_http=ctx.serves_http
    )
    notes: list[str] = list(_get(pack_rem, "notes", []) or [])

    fixed = select_fixed_version(finding, ast, pack, ecosystem)
    if fixed is None:
        # Req 18.9: no fix known -> say so and list only pack mitigations.
        return Remediation(
            upgrade_commands=[],
            mitigations=mitigations,
            notes=["No fix is available for this finding."] + notes,
            fix_available=False,
        )

    commands: list[str] = []
    for pc in _get(pack_rem, "commands", []) or []:
        cmd = _get(pc, "command")
        if cmd:
            commands.append(cmd)
    generated = upgrade_command(ecosystem, ctx.package_manager, finding.item_name, fixed)
    if generated and generated not in commands:
        commands.append(generated)
    elif generated is None and not commands:
        notes.append(
            f"Upgrade {finding.item_name} to {fixed}; no upgrade command template is "
            f"available for ecosystem {ecosystem or 'unknown'}."
        )
    notes.insert(0, f"Upgrade {finding.item_name} from {finding.detected_version} to {fixed}.")
    return Remediation(
        upgrade_commands=commands, mitigations=mitigations, notes=notes, fix_available=True
    )
