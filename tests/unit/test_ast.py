"""Unit tests for AST models and build_ast (Req 5.1, 5.3, 5.8, 6.7, 15.9)."""

from types import SimpleNamespace

from cve_sentinel.model import AffectedEntry, VersionRange, VulnerabilityModel
from cve_sentinel.versioning import (
    Bound,
    VersionConstraint,
    ast_from_json,
    ast_to_json,
    build_ast,
)


def _model(*entries: AffectedEntry) -> VulnerabilityModel:
    return VulnerabilityModel(cve_id="CVE-2000-0001", affected=list(entries))


def _entry(versions, **kw) -> AffectedEntry:
    kw.setdefault("source", "cna")
    return AffectedEntry(versions=versions, **kw)


def _vr(version, status="affected", lt=None, lte=None, vt=None):
    return VersionRange(version=version, status=status, less_than=lt,
                        less_than_or_equal=lte, version_type=vt)


def _cons(ast, i=0):
    return ast.nodes[i].constraints


def test_less_than_gives_exclusive_upper():
    ast = build_ast(_model(_entry([_vr("1.0.0", lt="2.0.0", vt="semver")], package_name="p")), None)
    c = _cons(ast)[0]
    assert c.scheme == "semver"
    assert c.lower == Bound(version="1.0.0", inclusive=True)
    assert c.upper == Bound(version="2.0.0", inclusive=False)


def test_less_than_or_equal_gives_inclusive_upper():
    ast = build_ast(_model(_entry([_vr("1.0.0", lte="2.0.0", vt="semver")], package_name="p")), None)
    assert _cons(ast)[0].upper == Bound(version="2.0.0", inclusive=True)


def test_zero_lower_bound_is_open():
    ast = build_ast(_model(_entry([_vr("0", lt="1.5.0", vt="semver")], package_name="p")), None)
    c = _cons(ast)[0]
    assert c.lower is None and c.upper == Bound(version="1.5.0", inclusive=False)


def test_bare_version_is_exact():
    ast = build_ast(_model(_entry([_vr("1.2.3", vt="semver")], package_name="p")), None)
    c = _cons(ast)[0]
    assert c.lower == c.upper == Bound(version="1.2.3", inclusive=True)


def test_unaffected_is_exclusion_and_fixed_version():
    ast = build_ast(_model(_entry(
        [_vr("0", lt="1.2.1", vt="semver"), _vr("1.2.1", "unaffected", vt="semver")],
        package_name="p")), None)
    node = ast.nodes[0]
    assert any(c.exclude for c in node.constraints)
    assert node.fixed_versions == ["1.2.1"]


def test_unknown_status_ignored():
    ast = build_ast(_model(_entry([_vr("1.0.0", "unknown")], package_name="p")), None)
    assert ast.nodes[0].constraints == []


def test_default_status_affected_without_ranges_is_unbounded():
    ast = build_ast(_model(_entry([], package_name="p", default_status="affected")), None)
    c = _cons(ast)[0]
    assert c.lower is None and c.upper is None and not c.exclude


def test_scheme_from_purl_and_cpe():
    a = build_ast(_model(_entry([_vr("1.0", lt="2.0")], purl="pkg:pypi/x")), None)
    assert _cons(a)[0].scheme == "pep440"
    assert a.nodes[0].identity.ecosystem == "pypi"
    b = build_ast(_model(_entry([_vr("1.0", lt="2.0")], cpes=["cpe:2.3:a:v:p:*"])), None)
    assert _cons(b)[0].scheme == "cpe"
    c = build_ast(_model(_entry([_vr("1.0", lt="2.0")], package_name="p")), None)
    assert _cons(c)[0].scheme == "generic"


def test_same_identity_entries_merge():
    ast = build_ast(_model(
        _entry([_vr("1.0.0", lt="2.0.0", vt="semver")], package_name="p"),
        _entry([_vr("3.0.0", lt="4.0.0", vt="semver")], package_name="P", source="adp"),
    ), None)
    assert len(ast.nodes) == 1 and len(_cons(ast)) == 2


def test_constraint_ref_roundtrip():
    c = VersionConstraint(scheme="semver", lower=Bound(version="1.0.0", inclusive=False),
                          upper=Bound(version="2.0.0", inclusive=True), exclude=True, source="pack")
    assert VersionConstraint.from_ref(c.to_ref()) == c


def test_json_roundtrip_and_order_independence():
    m1 = _model(
        _entry([_vr("1.0.0", lt="2.0.0", vt="semver"), _vr("3.0.0", vt="semver")], package_name="a"),
        _entry([_vr("0", lte="9", vt="semver")], package_name="b"),
    )
    m2 = _model(m1.affected[1], _entry(list(reversed(m1.affected[0].versions)), package_name="a"))
    j1 = ast_to_json(build_ast(m1, None))
    assert j1 == ast_to_json(build_ast(m2, None))
    assert ast_to_json(ast_from_json(j1)) == j1


def _pack(ranges, **kw):
    fp = SimpleNamespace(name="p", purl=None, cpe=None, ecosystem=None, version_type="semver",
                         ranges=ranges, shared_libs=["libbrotlidec.so*"], symbols=["Sym"], **kw)
    return SimpleNamespace(name="pk", version="1", fingerprints=[fp])


def test_pack_fingerprints_added_and_matching_ranges_no_discrepancy():
    m = _model(_entry([_vr("1.0.0", lt="2.0.0", vt="semver")], package_name="p"))
    pack = _pack([{"lower": "1.0.0", "upper": "2.0.0"}])
    ast = build_ast(m, pack)
    assert ast.discrepancies == []
    assert {f.value for f in ast.nodes[0].fingerprints} == {"libbrotlidec.so*", "Sym"}
    assert len(_cons(ast)) == 1


def test_pack_range_conflict_records_discrepancy_and_record_wins():
    m = _model(_entry([_vr("1.0.0", lt="2.0.0", vt="semver")], package_name="p"))
    pack = _pack([{"lower": "1.0.0", "upper": "3.0.0"}])
    ast = build_ast(m, pack)
    assert len(ast.discrepancies) == 1
    d = ast.discrepancies[0]
    assert d.pack == "pk" and d.record_ranges != d.pack_ranges
    assert all(c.source == "record" for c in _cons(ast))


def test_pack_only_package_uses_pack_ranges():
    pack = _pack([{"lower": "1.0.0", "upper": "2.0.0", "upper_inclusive": True}])
    ast = build_ast(_model(), pack)
    c = _cons(ast)[0]
    assert c.source == "pack" and c.upper == Bound(version="2.0.0", inclusive=True)
    assert ast.discrepancies == []
