"""Unit tests for ``evaluate`` (Requirements 5.2, 5.4, 5.5, 5.7)."""

from __future__ import annotations

import itertools

from cve_sentinel.model.inventory import InventoryItem
from cve_sentinel.versioning import (
    AffectedAST, Bound, PackageIdentity, PackageNode, RuntimeFingerprint,
    VersionConstraint, evaluate,
)
from cve_sentinel.versioning.evaluate import MatchStatus


def vc(scheme="semver", lo=None, hi=None, lo_inc=True, hi_inc=False, exclude=False):
    return VersionConstraint(
        scheme=scheme,
        lower=Bound(version=lo, inclusive=lo_inc) if lo else None,
        upper=Bound(version=hi, inclusive=hi_inc) if hi else None,
        exclude=exclude,
    )


def node(constraints, purl="pkg:npm/brotli", name="brotli", fps=(), **kw):
    return PackageNode(
        identity=PackageIdentity(purl=purl, name=name, ecosystem="npm", **kw),
        constraints=list(constraints), fingerprints=list(fps),
    )


def item(version, name="brotli", purl="pkg:npm/brotli@1.0.0", **kw):
    return InventoryItem(name=name, version=version, purl=purl, location="/x", **kw)


def ast_of(*nodes):
    return AffectedAST(cve_id="CVE-2000-0001", nodes=list(nodes))


def test_match_and_bounds():
    a = ast_of(node([vc(lo="1.0.3", hi="1.2.1")]))
    assert evaluate(a, item("1.0.3")).status is MatchStatus.MATCH
    assert evaluate(a, item("1.2.0")).constraint is not None
    assert evaluate(a, item("1.2.1")).status is MatchStatus.NO_MATCH
    assert evaluate(a, item("1.0.2")).status is MatchStatus.NO_MATCH


def test_inclusive_upper_and_exact():
    a = ast_of(node([vc(lo="2.0.0", hi="2.0.0", hi_inc=True)]))
    assert evaluate(a, item("2.0.0")).status is MatchStatus.MATCH
    assert evaluate(a, item("2.0.1")).status is MatchStatus.NO_MATCH


def test_identity_mismatch_is_no_match():
    a = ast_of(node([vc()]))
    assert evaluate(a, item("1.0.0", name="other", purl="pkg:npm/other@1")).status is MatchStatus.NO_MATCH
    # same name, different ecosystem
    assert evaluate(a, item("1.0.0", purl="pkg:pypi/brotli@1.0.0")).status is MatchStatus.NO_MATCH


def test_name_match_without_purl_and_fingerprint_match():
    n = node([vc(hi="2.0.0")], purl=None, name="libfoo",
             fps=[RuntimeFingerprint(kind="shared_lib", value="libbrotlidec.so*")])
    a = ast_of(n)
    it = InventoryItem(name="LibFoo", version="1.0.0", location="/l")
    assert evaluate(a, it).status is MatchStatus.MATCH
    it2 = InventoryItem(name="x", version="1.0.0", location="/usr/lib/libbrotlidec.so.1")
    assert evaluate(a, it2).status is MatchStatus.MATCH


def test_exclusion_beats_range():
    a = ast_of(node([vc(hi="2.0.0"), vc(lo="1.5.0", hi="1.6.0", exclude=True)]))
    r = evaluate(a, item("1.5.5"))
    assert r.status is MatchStatus.NO_MATCH and r.constraint.exclude
    assert evaluate(a, item("1.4.0")).status is MatchStatus.MATCH


def test_unparseable_item_is_indeterminate_with_raw():
    a = ast_of(node([vc(hi="2.0.0")]))
    r = evaluate(a, item("not.a.version!!"))
    assert r.status is MatchStatus.INDETERMINATE
    assert r.raw_version == "not.a.version!!"


def test_unparseable_irrelevant_when_other_constraint_matches_or_identity_missing():
    a = ast_of(node([vc(hi="2.0.0"), vc(scheme="semver", lo="bad!!", hi="also bad")]))
    assert evaluate(a, item("1.0.0")).status is MatchStatus.MATCH
    assert evaluate(a, item("9.9.9", name="zzz", purl="pkg:npm/zzz@1")).status is MatchStatus.NO_MATCH


def test_pep440_scheme_for_pypi():
    n = PackageNode(
        identity=PackageIdentity(purl="pkg:pypi/brotlicffi", name="brotlicffi", ecosystem="pypi"),
        constraints=[vc(scheme="pep440", hi="1.2.1.0")],
    )
    it = InventoryItem(name="brotlicffi", version="1.2.0.0", purl="pkg:pypi/brotlicffi@1.2.0.0", location="/")
    assert evaluate(ast_of(n), it).status is MatchStatus.MATCH
    it2 = it.model_copy(update={"version": "1.2.1.0", "purl": "pkg:pypi/brotlicffi@1.2.1.0"})
    assert evaluate(ast_of(n), it2).status is MatchStatus.NO_MATCH


def test_order_independence():
    cons = [vc(hi="2.0.0"), vc(lo="0.1.0", hi="1.0.0"), vc(lo="1.5.0", hi="1.6.0", exclude=True),
            vc(lo="5.0.0", hi="6.0.0")]
    n2 = node([vc(lo="1.0.0", hi="3.0.0")], purl="pkg:npm/brotli", name="brotli")
    for v in ("0.5.0", "1.5.5", "1.9.0", "4.0.0", "zzz"):
        results = []
        for perm in itertools.permutations(cons):
            for nodes in ([node(perm), n2], [n2, node(perm)]):
                results.append(evaluate(ast_of(*nodes), item(v)))
        assert all(r == results[0] for r in results), v
