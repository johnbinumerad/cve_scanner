"""Affected AST models, ``build_ast`` and canonical JSON (Requirements 5.1, 5.3, 5.8, 6.7, 15.9).

CVE-agnostic: converts the ``affected`` entries of a ``VulnerabilityModel`` into
package nodes holding version constraints and runtime fingerprints, optionally
merged with Detection Pack data (duck-typed; see ``_merge_pack``).
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from cve_sentinel.model.findings import ConstraintRef
from cve_sentinel.model.serialization import canonical_dumps
from cve_sentinel.model.vulnerability import AffectedEntry, VersionRange, VulnerabilityModel

from .schemes import purl_type, select_scheme

SchemeName = Literal["semver", "pep440", "cpe", "generic", "rpm", "deb", "maven"]
FingerprintKind = Literal["shared_lib", "symbol", "binary", "string"]

# Version tokens in CVE records that carry no real lower/upper bound.
_UNBOUNDED_TOKENS = frozenset({"", "*", "unspecified", "n/a", "unknown"})


class _Base(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Bound(_Base):
    version: str
    inclusive: bool = True


class VersionConstraint(_Base):
    scheme: SchemeName
    lower: Bound | None = None
    upper: Bound | None = None
    exclude: bool = False  # unaffected range
    source: str = "record"  # "record" | "pack"

    def to_ref(self) -> ConstraintRef:
        """Snapshot recorded on a Finding."""
        return ConstraintRef(
            scheme=self.scheme,
            lower=self.lower.version if self.lower else None,
            lower_inclusive=self.lower.inclusive if self.lower else True,
            upper=self.upper.version if self.upper else None,
            upper_inclusive=self.upper.inclusive if self.upper else False,
            exclude=self.exclude,
            source=self.source,
        )

    @classmethod
    def from_ref(cls, ref: ConstraintRef) -> VersionConstraint:
        return cls(
            scheme=ref.scheme,
            lower=Bound(version=ref.lower, inclusive=ref.lower_inclusive) if ref.lower is not None else None,
            upper=Bound(version=ref.upper, inclusive=ref.upper_inclusive) if ref.upper is not None else None,
            exclude=ref.exclude,
            source=ref.source,
        )

    def describe(self) -> str:
        if self.lower and self.upper and self.lower == self.upper and self.lower.inclusive:
            body = f"== {self.lower.version}"
        else:
            parts = []
            if self.lower:
                parts.append(f"{'>=' if self.lower.inclusive else '>'} {self.lower.version}")
            if self.upper:
                parts.append(f"{'<=' if self.upper.inclusive else '<'} {self.upper.version}")
            body = ", ".join(parts) or "*"
        return f"not({body})" if self.exclude else body


class PackageIdentity(_Base):
    purl: str | None = None
    cpes: list[str] = Field(default_factory=list)
    name: str | None = None
    vendor: str | None = None
    ecosystem: str | None = None


class RuntimeFingerprint(_Base):
    kind: FingerprintKind
    value: str  # shared-lib glob, symbol, binary name or string
    source: str = "record"


class PackageNode(_Base):
    identity: PackageIdentity
    constraints: list[VersionConstraint] = Field(default_factory=list)
    fingerprints: list[RuntimeFingerprint] = Field(default_factory=list)
    fixed_versions: list[str] = Field(default_factory=list)
    default_status: str | None = None

    def label(self) -> str:
        i = self.identity
        return i.purl or i.name or (i.cpes[0] if i.cpes else "<unknown>")


class Discrepancy(_Base):
    package: str
    record_ranges: list[str]
    pack_ranges: list[str]
    pack: str | None = None
    message: str = "pack range differs from CVE record range; record range used"


class AffectedAST(_Base):
    cve_id: str
    nodes: list[PackageNode] = Field(default_factory=list)
    discrepancies: list[Discrepancy] = Field(default_factory=list)


# --------------------------------------------------------------------------
# Conversion from CVE records
# --------------------------------------------------------------------------

def _token(value: str | None) -> str | None:
    """Return the stripped bound token, or None when it means 'no bound'."""
    if value is None:
        return None
    v = value.strip()
    return None if v.lower() in _UNBOUNDED_TOKENS else v


def _scheme_for(entry: AffectedEntry, vr: VersionRange) -> SchemeName:
    vt = vr.version_type
    if entry.purl or vt:
        return select_scheme(entry.purl, vt).name  # type: ignore[return-value]
    return "cpe" if entry.cpes else "generic"


def range_to_constraint(entry: AffectedEntry, vr: VersionRange) -> VersionConstraint | None:
    """Convert one CVE ``versions[]`` item; ``unknown`` status yields None (Req 5.3)."""
    if vr.status == "unknown":
        return None
    scheme = _scheme_for(entry, vr)
    raw_version = vr.version.strip()
    upper_tok = _token(vr.less_than)
    upper_inclusive = False
    if upper_tok is None:
        upper_tok = _token(vr.less_than_or_equal)
        upper_inclusive = True
    upper = Bound(version=upper_tok, inclusive=upper_inclusive) if upper_tok else None

    lower: Bound | None
    if upper is not None:
        # "0" (and wildcard tokens) as lower bound mean no lower bound.
        low = _token(raw_version)
        lower = Bound(version=low, inclusive=True) if low and low != "0" else None
    elif raw_version.lower() in _UNBOUNDED_TOKENS:
        lower = None  # whole range
    else:
        # Bare version: exact match.
        lower = Bound(version=raw_version, inclusive=True)
        upper = Bound(version=raw_version, inclusive=True)
    return VersionConstraint(
        scheme=scheme, lower=lower, upper=upper, exclude=vr.status == "unaffected", source="record"
    )


def _identity_for(entry: AffectedEntry) -> PackageIdentity:
    return PackageIdentity(
        purl=entry.purl,
        cpes=sorted(set(entry.cpes)),
        name=entry.package_name or entry.product,
        vendor=entry.vendor,
        ecosystem=purl_type(entry.purl) if entry.purl else None,
    )


def _identity_key(i: PackageIdentity) -> tuple[Any, ...]:
    return (i.purl, tuple(i.cpes), (i.name or "").lower(), (i.vendor or "").lower(), i.ecosystem)


def _node_from_entry(entry: AffectedEntry) -> PackageNode:
    constraints: list[VersionConstraint] = []
    fixed: list[str] = []
    saw_affected = False
    for vr in entry.versions:
        c = range_to_constraint(entry, vr)
        if c is None:
            continue
        constraints.append(c)
        if c.exclude:
            # Unaffected ranges are the source of fixed versions.
            if c.lower and c.lower.version != "0":
                fixed.append(c.lower.version)
        else:
            saw_affected = True
    if entry.default_status == "affected" and not saw_affected:
        # Everything is affected unless excluded.
        scheme = constraints[0].scheme if constraints else _scheme_for(
            entry, VersionRange(version="*", status="affected")
        )
        constraints.append(VersionConstraint(scheme=scheme, source="record"))
    return PackageNode(
        identity=_identity_for(entry),
        constraints=constraints,
        fixed_versions=fixed,
        default_status=entry.default_status,
    )


def _dedupe(items: list[Any]) -> list[Any]:
    seen: set[str] = set()
    out = []
    for it in items:
        k = canonical_dumps(it.model_dump(mode="json"))
        if k not in seen:
            seen.add(k)
            out.append(it)
    return out


# --------------------------------------------------------------------------
# Pack merge (duck-typed so it does not depend on the pack schema, task 7.1)
# --------------------------------------------------------------------------

def _get(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _pack_constraint(rng: Any, default_scheme: SchemeName) -> VersionConstraint:
    lower, upper = _get(rng, "lower"), _get(rng, "upper")
    if isinstance(lower, str) or lower is None:
        lower_b = Bound(version=lower, inclusive=bool(_get(rng, "lower_inclusive", True))) if lower else None
    else:
        lower_b = Bound(version=_get(lower, "version"), inclusive=bool(_get(lower, "inclusive", True)))
    if isinstance(upper, str) or upper is None:
        upper_b = Bound(version=upper, inclusive=bool(_get(rng, "upper_inclusive", False))) if upper else None
    else:
        upper_b = Bound(version=_get(upper, "version"), inclusive=bool(_get(upper, "inclusive", False)))
    return VersionConstraint(
        scheme=_get(rng, "scheme") or default_scheme,
        lower=lower_b,
        upper=upper_b,
        exclude=bool(_get(rng, "exclude", False)),
        source="pack",
    )


def _range_key(c: VersionConstraint) -> tuple[Any, ...]:
    return (
        c.exclude,
        (c.lower.version, c.lower.inclusive) if c.lower else None,
        (c.upper.version, c.upper.inclusive) if c.upper else None,
    )


def _find_node(nodes: list[PackageNode], fp: Any) -> PackageNode | None:
    purl, name = _get(fp, "purl"), _get(fp, "name")
    cpes = {c for c in ([_get(fp, "cpe")] + list(_get(fp, "cpes", []) or [])) if c}
    for n in nodes:
        i = n.identity
        if purl and i.purl == purl:
            return n
        if cpes and cpes & set(i.cpes):
            return n
        if name and i.name and i.name.lower() == str(name).lower():
            return n
    return None


def _merge_pack(nodes: list[PackageNode], discrepancies: list[Discrepancy], pack: Any) -> None:
    pack_name = _get(pack, "name")
    for fp in _get(pack, "fingerprints", []) or []:
        node = _find_node(nodes, fp)
        purl = _get(fp, "purl")
        ecosystem = _get(fp, "ecosystem") or (purl_type(purl) if purl else None)
        if node is None:
            cpe_list = [c for c in ([_get(fp, "cpe")] + list(_get(fp, "cpes", []) or [])) if c]
            node = PackageNode(
                identity=PackageIdentity(
                    purl=purl, cpes=sorted(set(cpe_list)), name=_get(fp, "name"), ecosystem=ecosystem
                )
            )
            nodes.append(node)
        default_scheme: SchemeName = (
            node.constraints[0].scheme if node.constraints
            else select_scheme(purl or ecosystem, _get(fp, "version_type")).name  # type: ignore[assignment]
        )
        pack_cons = [_pack_constraint(r, default_scheme) for r in (_get(fp, "ranges", []) or [])]
        record_cons = [c for c in node.constraints if c.source == "record"]
        if pack_cons:
            if record_cons:
                if {_range_key(c) for c in record_cons} != {_range_key(c) for c in pack_cons}:
                    discrepancies.append(Discrepancy(
                        package=node.label(),
                        record_ranges=sorted(c.describe() for c in record_cons),
                        pack_ranges=sorted(c.describe() for c in pack_cons),
                        pack=pack_name,
                    ))  # record wins: pack constraints are not added
            else:
                node.constraints.extend(pack_cons)
        for kind, attr in (("shared_lib", "shared_libs"), ("symbol", "symbols"),
                           ("binary", "binaries"), ("string", "strings")):
            for value in _get(fp, attr, []) or []:
                node.fingerprints.append(RuntimeFingerprint(kind=kind, value=value, source="pack"))


def build_ast(model: VulnerabilityModel, pack: Any | None = None) -> AffectedAST:
    """Build the canonical ``AffectedAST`` from a model and an optional pack."""
    merged: dict[tuple[Any, ...], PackageNode] = {}
    for entry in model.affected:
        node = _node_from_entry(entry)
        key = _identity_key(node.identity)
        if key in merged:
            existing = merged[key]
            existing.constraints.extend(node.constraints)
            existing.fixed_versions.extend(node.fixed_versions)
            existing.default_status = existing.default_status or node.default_status
        else:
            merged[key] = node
    nodes = list(merged.values())
    discrepancies: list[Discrepancy] = []
    if pack is not None:
        _merge_pack(nodes, discrepancies, pack)
    return canonicalize(AffectedAST(cve_id=model.cve_id, nodes=nodes, discrepancies=discrepancies))


# --------------------------------------------------------------------------
# Canonical JSON
# --------------------------------------------------------------------------

def _sorted(items: list[Any]) -> list[Any]:
    return sorted(_dedupe(items), key=lambda m: canonical_dumps(m.model_dump(mode="json")))


def canonicalize(ast: AffectedAST) -> AffectedAST:
    """Return a copy with nodes, constraints, fingerprints, etc. deduped and sorted."""
    nodes = [
        PackageNode(
            identity=n.identity.model_copy(update={"cpes": sorted(set(n.identity.cpes))}),
            constraints=_sorted(n.constraints),
            fingerprints=_sorted(n.fingerprints),
            fixed_versions=sorted(set(n.fixed_versions)),
            default_status=n.default_status,
        )
        for n in ast.nodes
    ]
    return AffectedAST(cve_id=ast.cve_id, nodes=_sorted(nodes), discrepancies=_sorted(ast.discrepancies))


def ast_to_json(ast: AffectedAST) -> str:
    return canonical_dumps(canonicalize(ast).model_dump(mode="json"))


def ast_from_json(text: str) -> AffectedAST:
    return canonicalize(AffectedAST.model_validate_json(text))
