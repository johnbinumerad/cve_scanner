"""Unit tests for the Remediation_Engine (Req 18)."""
from __future__ import annotations

from cve_sentinel.model.findings import Finding
from cve_sentinel.packs.schema import DetectionPack
from cve_sentinel.remediation import TargetContext, remediate
from cve_sentinel.remediation.ecosystems import upgrade_command
from cve_sentinel.versioning.ast import AffectedAST, PackageIdentity, PackageNode


def _finding(name="brotli", version="1.1.0"):
    return Finding(target_id="t", item_name=name, detected_version=version,
                   location="/x", status="affected")


def _pack(**rem):
    return DetectionPack(name="p", version="1", cve_ids=["CVE-2026-111497"], remediation=rem)


BROTLI = _pack(
    fixed_versions=[{"line": "1.0", "version": "1.0.10"}, {"line": "1.1", "version": "1.1.1"},
                    {"line": "1.2", "version": "1.2.1"}],
    commands=[{"manager": "pip", "command": "pip install -U brotli"}],
    mitigations=[{"title": "nginx", "kind": "nginx", "snippet": "proxy_set_header Accept-Encoding '';"},
                 {"title": "note", "kind": "generic", "snippet": "monitor"}],
    notes=["pack note"],
)


def test_pack_fixed_version_per_release_line():
    for det, fixed in [("1.0.5", "1.0.10"), ("1.1.0", "1.1.1"), ("1.2.0", "1.2.1")]:
        r = remediate(_finding(version=det), None, BROTLI, TargetContext(ecosystem="pypi"))
        assert r.fix_available
        assert fixed in r.notes[0]
        assert "pip install -U brotli" in r.upgrade_commands
        assert any(fixed in c for c in r.upgrade_commands)
        assert "pack note" in r.notes


def test_ast_fallback_minimal_on_same_line():
    ast = AffectedAST(cve_id="CVE-1-1", nodes=[PackageNode(
        identity=PackageIdentity(name="left-pad", ecosystem="npm"),
        fixed_versions=["1.3.2", "1.3.1", "2.0.0"])])
    r = remediate(_finding("left-pad", "1.3.0"), ast, None, TargetContext())
    assert r.fix_available
    assert r.upgrade_commands == ["npm install left-pad@1.3.1"]


def test_no_fix_lists_only_pack_mitigations():
    pack = _pack(commands=[{"manager": "pip", "command": "pip install x"}],
                 mitigations=[{"title": "m", "kind": "nginx", "snippet": "s"}])
    r = remediate(_finding(version="9.9.9"), None, pack, TargetContext())
    assert not r.fix_available
    assert r.upgrade_commands == []
    assert [m.title for m in r.mitigations] == ["m"]
    assert "No fix is available" in r.notes[0]


def test_no_fix_no_pack():
    r = remediate(_finding(), None, None, None)
    assert not r.fix_available and r.mitigations == [] and r.upgrade_commands == []


def test_http_mitigations_filtered_when_not_http():
    r = remediate(_finding(), None, BROTLI, TargetContext(serves_http=False))
    assert [m.kind for m in r.mitigations] == ["generic"]
    r = remediate(_finding(), None, BROTLI, TargetContext(serves_http=True))
    assert {m.kind for m in r.mitigations} == {"nginx", "generic"}


def test_command_templates_text_and_quoted():
    assert upgrade_command("pypi", None, "requests", "2.0") == "pip install --upgrade 'requests==2.0'" or \
        upgrade_command("pypi", None, "requests", "2.0") == "pip install --upgrade requests==2.0"
    assert upgrade_command("nuget", None, "Foo", "1.0") == "dotnet add package Foo --version 1.0"
    assert upgrade_command(None, "yarn", "a", "1.0") == "yarn add a@1.0"
    assert upgrade_command(None, "poetry", "a", "1.0") == "poetry add a@1.0"
    assert upgrade_command(None, "apt", "a", "1.0") == "apt-get install --only-upgrade a=1.0"
    assert upgrade_command(None, "yum", "a", "1.0") == "yum update a-1.0"
    assert upgrade_command("cargo", None, "a", "1.0") is None
    assert upgrade_command("npm", None, "a;rm", "1.0") == "npm install 'a;rm@1.0'"


def test_no_subprocess_import():
    import cve_sentinel.remediation.engine as e, cve_sentinel.remediation.ecosystems as c
    import cve_sentinel.remediation.mitigations as m
    for mod in (e, c, m):
        assert "subprocess" not in open(mod.__file__).read().replace('"subprocess"', "")
