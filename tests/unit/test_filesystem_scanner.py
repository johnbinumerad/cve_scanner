"""Unit tests for path containment, lockfile parsers, SBOM parser, FilesystemScanner."""
from __future__ import annotations

import json
import os

import pytest

from cve_sentinel.model.inventory import Target
from cve_sentinel.scan.scanner import ScanContext
from cve_sentinel.scanners.filesystem import FilesystemScanner
from cve_sentinel.scanners.lockfiles import (
    LockfileParseError,
    parse_cargo_lock,
    parse_deps_json,
    parse_go_sum,
    parse_package_lock,
    parse_pipfile_lock,
    parse_poetry_lock,
    parse_requirements,
    parse_yarn_lock,
)
from cve_sentinel.scanners.paths import is_within
from cve_sentinel.scanners.sbom import parse_sbom
from cve_sentinel.versioning.ast import AffectedAST


def test_is_within(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "a").mkdir()
    assert is_within(root, root / "a" / "f")
    assert is_within(root, root)
    assert not is_within(root, root / ".." / "x")
    assert not is_within(root, tmp_path / "rootless")


def test_is_within_symlink_escape(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    os.symlink(outside, root / "link")
    assert not is_within(root, root / "link" / "x")


def test_package_lock_v3_and_scoped():
    text = json.dumps({"packages": {
        "": {"name": "app"},
        "node_modules/brotli": {"version": "1.0.9"},
        "node_modules/@scope/pkg": {"version": "2.0.0"},
    }})
    items = parse_package_lock(text, "/p/package-lock.json")
    assert {(i.name, i.version, i.purl) for i in items} == {
        ("brotli", "1.0.9", "pkg:npm/brotli@1.0.9"),
        ("@scope/pkg", "2.0.0", "pkg:npm/%40scope/pkg@2.0.0"),
    }
    assert all(i.location == "/p/package-lock.json" for i in items)


def test_package_lock_v1_nested():
    text = json.dumps({"dependencies": {"a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}}}})
    assert [i.name for i in parse_package_lock(text, "p")] == ["a", "b"]


def test_yarn_lock():
    text = '# yarn lockfile v1\n\nbrotli@^1.0.0, brotli@^1.0.3:\n  version "1.0.9"\n  resolved "x"\n\n"@s/p@^2":\n  version "2.1.0"\n'
    items = parse_yarn_lock(text, "yarn.lock")
    assert {(i.name, i.version) for i in items} == {("brotli", "1.0.9"), ("@s/p", "2.1.0")}


def test_requirements_pinned_only():
    text = "# c\nRequests==2.31.0\nurllib3[socks]==2.0.0 ; python_version>'3'\nflask>=2\n-r other.txt\n"
    items = parse_requirements(text, "requirements.txt")
    assert [(i.name, i.version, i.purl) for i in items] == [
        ("requests", "2.31.0", "pkg:pypi/requests@2.31.0"),
        ("urllib3", "2.0.0", "pkg:pypi/urllib3@2.0.0"),
    ]


def test_poetry_pipfile_go_cargo_deps():
    poetry = '[[package]]\nname = "Brotli"\nversion = "1.1.0"\n'
    assert parse_poetry_lock(poetry, "p")[0].purl == "pkg:pypi/brotli@1.1.0"
    pip = json.dumps({"default": {"requests": {"version": "==2.0.0"}}, "develop": {}})
    assert parse_pipfile_lock(pip, "p")[0].purl == "pkg:pypi/requests@2.0.0"
    gosum = "github.com/foo/bar v1.2.3 h1:abc=\ngithub.com/foo/bar v1.2.3/go.mod h1:def=\n"
    go = parse_go_sum(gosum, "go.sum")
    assert len(go) == 1 and go[0].purl == "pkg:golang/github.com/foo/bar@v1.2.3"
    cargo = '[[package]]\nname = "brotli-decompressor"\nversion = "4.0.0"\n'
    assert parse_cargo_lock(cargo, "p")[0].purl == "pkg:cargo/brotli-decompressor@4.0.0"
    deps = json.dumps({"libraries": {"Newtonsoft.Json/13.0.1": {"type": "package"}, "App/1.0.0": {"type": "project"}}})
    assert [i.purl for i in parse_deps_json(deps, "a.deps.json")] == ["pkg:nuget/Newtonsoft.Json@13.0.1"]


@pytest.mark.parametrize("fn,text", [
    (parse_package_lock, "{not json"),
    (parse_package_lock, "[]"),
    (parse_yarn_lock, "garbage line without colon"),
    (parse_poetry_lock, "[[package"),
    (parse_go_sum, "onlyone"),
    (parse_cargo_lock, '[[package]]\nname = "x"\n'),
    (parse_deps_json, "{}"),
    (parse_pipfile_lock, "{}"),
])
def test_malformed_raises(fn, text):
    with pytest.raises(LockfileParseError) as ei:
        fn(text, "bad/file")
    assert ei.value.path == "bad/file"


def test_sbom_cyclonedx_and_spdx():
    cdx = json.dumps({"bomFormat": "CycloneDX", "components": [
        {"name": "brotli", "version": "1.0.9", "purl": "pkg:pypi/brotli@1.0.9",
         "components": [{"name": "n", "version": "1"}]}]})
    items = parse_sbom(cdx, "bom.json")
    assert [(i.name, i.ecosystem, i.location) for i in items] == [("brotli", "pypi", "bom.json"), ("n", None, "bom.json")]
    spdx = json.dumps({"spdxVersion": "SPDX-2.3", "packages": [
        {"name": "express", "versionInfo": "4.0.0",
         "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/express@4.0.0"}]},
        {"name": "noversion"}]})
    items = parse_sbom(spdx, "s.json")
    assert [(i.name, i.purl) for i in items] == [("express", "pkg:npm/express@4.0.0")]
    with pytest.raises(LockfileParseError):
        parse_sbom('{"foo": 1}', "x.json")


def _scan(params):
    return FilesystemScanner().scan(Target(id="t", kind="path", params=params), ScanContext(ast=AffectedAST(cve_id="CVE-2020-0001", nodes=[])))


def test_filesystem_scanner_discovery_malformed_and_symlink(tmp_path):
    root = tmp_path / "root"
    (root / "sub").mkdir(parents=True)
    (root / "requirements.txt").write_text("a==1.0\n")
    (root / "sub" / "package-lock.json").write_text("{bad")
    (root / ".git").mkdir()
    (root / ".git" / "yarn.lock").write_text("x@1:\n  version \"1\"\n")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "Cargo.lock").write_text('[[package]]\nname="evil"\nversion="1.0.0"\n')
    os.symlink(outside, root / "linkdir")
    os.symlink(outside / "Cargo.lock", root / "Cargo.lock")

    out = _scan({"path": str(root)})
    assert out.status == "scanned"
    assert [(i.name, i.location) for i in out.items] == [("a", str(root / "requirements.txt"))]
    assert any("parse error" in w and "package-lock.json" in w for w in out.warnings)
    assert any("escaping root" in w for w in out.warnings)
    assert not any(i.name == "evil" for i in out.items)


def test_filesystem_scanner_sbom_and_missing(tmp_path):
    bom = tmp_path / "bom.json"
    bom.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [{"name": "x", "version": "1"}]}))
    assert [i.name for i in _scan({"sbom": str(bom)}).items] == ["x"]
    assert _scan({"path": str(tmp_path / "nope")}).status == "failed"
    assert _scan({}).status == "failed"
