"""Evaluate an ``AffectedAST`` against an ``InventoryItem`` (Requirements 5.2, 5.4, 5.5, 5.6, 5.7).

CVE-agnostic. Semantics:

1. Identity: every node whose identity matches the item (PURL / name / CPE product /
   runtime fingerprint) contributes its constraints to one pooled set.
2. Any affected (non-exclude) constraint holding => candidate MATCH.
3. Any exclusion (unaffected range) holding => NO_MATCH; exclusions beat ranges.
4. A version that cannot be parsed (or compared) by a constraint's scheme makes that
   constraint *unknown*; unknowns that could change the outcome yield INDETERMINATE.

The result depends only on the *set* of nodes/constraints (ties are broken by canonical
JSON order), so it is independent of their order in the AST (Req 5.7).
"""

from __future__ import annotations

import fnmatch
import posixpath
import re
from dataclasses import dataclass
from enum import Enum

from cve_sentinel.model.inventory import InventoryItem
from cve_sentinel.model.serialization import canonical_dumps

from .ast import AffectedAST, Bound, PackageNode, VersionConstraint
from .base import Unparseable
from .schemes import GENERIC, Scheme, purl_type, select_scheme, SCHEMES


class MatchStatus(str, Enum):
    MATCH = "MATCH"
    NO_MATCH = "NO_MATCH"
    INDETERMINATE = "INDETERMINATE"


@dataclass(frozen=True)
class MatchResult:
    status: MatchStatus
    # MATCH: the affected constraint that held. NO_MATCH by exclusion: the exclusion.
    constraint: VersionConstraint | None = None
    package: str | None = None  # label of the (first, canonical) matched node
    raw_version: str | None = None  # set for INDETERMINATE (Req 5.5)
    reason: str = ""

    @property
    def is_match(self) -> bool:
        return self.status is MatchStatus.MATCH


# --------------------------------------------------------------------------
# Identity
# --------------------------------------------------------------------------

def _purl_base(purl: str) -> str:
    s = purl.strip().lower()
    s = s.split("#", 1)[0].split("?", 1)[0]
    head, sep, _ = s.rpartition("@")
    # '@' may belong to an npm scope (pkg:npm/%40scope/name); only strip if after last '/'
    if sep and "/" not in s[len(head):]:
        s = head
    return s


def _norm_name(name: str, ecosystem: str | None) -> str:
    n = name.strip().lower()
    if ecosystem == "pypi":
        n = re.sub(r"[-_.]+", "-", n)
    return n


def _cpe_product(cpe: str) -> str | None:
    parts = re.split(r"(?<!\\):", cpe)
    if len(parts) > 4 and parts[0] == "cpe":
        return parts[4].lower() or None
    return None


def _item_ecosystem(item: InventoryItem) -> str | None:
    if item.purl:
        return purl_type(item.purl)
    return purl_type(item.ecosystem) if item.ecosystem else None


def _identity_matches(node: PackageNode, item: InventoryItem) -> bool:
    ident = node.identity
    item_eco = _item_ecosystem(item)
    if ident.purl and item.purl:
        return _purl_base(ident.purl) == _purl_base(item.purl)
    if ident.ecosystem and item_eco and ident.ecosystem != item_eco:
        return False
    eco = ident.ecosystem or item_eco
    if ident.name and _norm_name(ident.name, eco) == _norm_name(item.name, eco):
        return True
    item_n = _norm_name(item.name, eco)
    if any(_cpe_product(c) == item_n for c in ident.cpes):
        return True
    names = {posixpath.basename(item.name), posixpath.basename(item.location)}
    for fp in node.fingerprints:
        if fp.kind in ("shared_lib", "binary") and any(fnmatch.fnmatchcase(n, fp.value) for n in names if n):
            return True
    return False


# --------------------------------------------------------------------------
# Constraint evaluation (three-valued: True / False / None = unknown)
# --------------------------------------------------------------------------

def _scheme_for(constraint: VersionConstraint, item: InventoryItem) -> Scheme:
    if constraint.scheme in SCHEMES and constraint.scheme != "generic":
        return SCHEMES[constraint.scheme]
    # "cpe"/"generic" constraints: let the item's ecosystem pick a better scheme (Req 5.4).
    eco = item.purl or item.ecosystem
    return select_scheme(eco) if eco else GENERIC


def _check_bound(scheme: Scheme, version: str, bound: Bound, upper: bool) -> bool | None:
    cmp = scheme.compare(version, bound.version)
    if isinstance(cmp, Unparseable):
        return None
    if upper:
        return cmp <= 0 if bound.inclusive else cmp < 0
    return cmp >= 0 if bound.inclusive else cmp > 0


def _holds(constraint: VersionConstraint, item: InventoryItem) -> bool | None:
    if constraint.lower is None and constraint.upper is None:
        return True  # unbounded
    scheme = _scheme_for(constraint, item)
    results: list[bool | None] = []
    if constraint.lower is not None:
        results.append(_check_bound(scheme, item.version, constraint.lower, upper=False))
    if constraint.upper is not None:
        results.append(_check_bound(scheme, item.version, constraint.upper, upper=True))
    if any(r is False for r in results):
        return False
    if any(r is None for r in results):
        return None
    return True


def _key(c: VersionConstraint) -> str:
    return canonical_dumps(c.model_dump(mode="json"))


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------

def evaluate(ast: AffectedAST, item: InventoryItem) -> MatchResult:
    """Return MATCH / NO_MATCH / INDETERMINATE for ``item`` against ``ast``."""
    nodes = sorted((n for n in ast.nodes if _identity_matches(n, item)),
                   key=lambda n: canonical_dumps(n.model_dump(mode="json")))
    if not nodes:
        return MatchResult(MatchStatus.NO_MATCH, reason="no package identity match")
    label = nodes[0].label()

    # Pool and canonically order constraints across all identity-matched nodes.
    pooled = {_key(c): c for n in nodes for c in n.constraints}
    ordered = [pooled[k] for k in sorted(pooled)]
    affected = [c for c in ordered if not c.exclude]
    exclusions = [c for c in ordered if c.exclude]

    aff = [(c, _holds(c, item)) for c in affected]
    exc = [(c, _holds(c, item)) for c in exclusions]

    excluded_by = next((c for c, r in exc if r is True), None)
    if excluded_by is not None:
        return MatchResult(MatchStatus.NO_MATCH, constraint=excluded_by, package=label,
                           reason="excluded by unaffected range")

    unknown = [c for c, r in (*aff, *exc) if r is None]
    matched = next((c for c, r in aff if r is True), None)
    exclusion_unknown = any(r is None for _, r in exc)

    if matched is not None and not exclusion_unknown:
        return MatchResult(MatchStatus.MATCH, constraint=matched, package=label)
    if unknown:
        return MatchResult(
            MatchStatus.INDETERMINATE, constraint=unknown[0], package=label,
            raw_version=item.version,
            reason=f"version {item.version!r} not comparable under scheme of {unknown[0].describe()}",
        )
    return MatchResult(MatchStatus.NO_MATCH, package=label, reason="no affected constraint holds")
