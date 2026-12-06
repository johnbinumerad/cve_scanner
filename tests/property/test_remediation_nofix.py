"""Property test for no-fix remediation (Requirements 18.9)."""
from __future__ import annotations

from hypothesis import given, settings, strategies as st

from cve_sentinel.model.findings import Finding
from cve_sentinel.packs.schema import DetectionPack
from cve_sentinel.remediation import TargetContext, remediate
from cve_sentinel.versioning.ast import AffectedAST, PackageIdentity, PackageNode

_NAMES = st.sampled_from(["brotli", "left-pad", "libfoo", "requests"])
_ECOS = st.sampled_from([None, "npm", "pypi", "deb", "rpm"])
_MANAGERS = st.sampled_from([None, "npm", "yarn", "pip", "poetry", "apt", "yum", "dotnet"])
_TEXT = st.text(alphabet="abcdefghij ", min_size=1, max_size=12).map(str.strip).filter(bool)


@st.composite
def _nofix_case(draw):
    major = draw(st.integers(1, 5))
    minor = draw(st.integers(0, 5))
    patch = draw(st.integers(1, 9))
    detected = f"{major}.{minor}.{patch}"
    name = draw(_NAMES)
    eco = draw(_ECOS)

    # Fixed versions that never apply: different release line, or same line but not newer.
    other_major = draw(st.integers(6, 9))
    inapplicable = [f"{other_major}.0.{draw(st.integers(0, 9))}"]
    if draw(st.booleans()):
        inapplicable.append(f"{major}.{minor}.{draw(st.integers(0, patch))}")

    pack_fixed = []
    if draw(st.booleans()):
        pack_fixed.append({"line": f"{other_major}.0", "version": f"{other_major}.0.9"})

    ast = None
    if draw(st.booleans()):
        ast = AffectedAST(cve_id="CVE-2026-111497", nodes=[PackageNode(
            identity=PackageIdentity(name=name, ecosystem=eco),
            fixed_versions=inapplicable)])

    mits = [{"title": t, "kind": k, "snippet": s} for t, k, s in draw(
        st.lists(st.tuples(_TEXT, st.sampled_from(["nginx", "generic", "envoy"]), _TEXT),
                 max_size=3))]
    cmds = [{"manager": "pip", "command": f"pip install {c}"} for c in
            draw(st.lists(_TEXT, max_size=2))]
    pack = None
    if draw(st.booleans()) or mits or cmds or pack_fixed:
        pack = DetectionPack(name="p", version="1", cve_ids=["CVE-2026-111497"],
                             remediation={"fixed_versions": pack_fixed, "commands": cmds,
                                          "mitigations": mits})
    ctx = TargetContext(package_manager=draw(_MANAGERS), ecosystem=draw(_ECOS))
    finding = Finding(target_id="t", item_name=name, detected_version=detected,
                      location="/x", status="affected")
    return finding, ast, pack, ctx, mits


# Feature: cve-sentinel, Property 25: Missing fixed version produces no-fix remediation
@settings(max_examples=100, deadline=None)
@given(_nofix_case())
def test_missing_fixed_version_produces_no_fix_remediation(case):
    """**Validates: Requirements 18.9**"""
    finding, ast, pack, ctx, mits = case
    rem = remediate(finding, ast, pack, ctx)

    assert rem.fix_available is False
    assert rem.upgrade_commands == []
    assert any("no fix" in n.lower() for n in rem.notes)
    # Only pack-supplied mitigations are listed (serves_http unknown -> none filtered).
    assert [(m.title, m.kind, m.snippet) for m in rem.mitigations] == [
        (m["title"], m["kind"], m["snippet"]) for m in mits]
