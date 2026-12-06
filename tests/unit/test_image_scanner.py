"""Offline tests for ImageScanner using small in-memory tarballs (Req 10.1-10.6)."""
from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path

from cve_sentinel.config.model import ConfigModel
from cve_sentinel.model.inventory import Target
from cve_sentinel.scan.scanner import ScanContext
from cve_sentinel.scanners.image import ImageScanner
from cve_sentinel.scanners.remote import ConnectionFailed
from cve_sentinel.versioning.ast import AffectedAST

DPKG = "Package: bash\nVersion: 5.1-6\nStatus: install ok installed\n\nPackage: gone\nVersion: 1\nStatus: deinstall ok config-files\n"
APK = "P:musl\nV:1.2.3-r0\n\nP:busybox\nV:1.36.0-r1\n"
REQS = "requests==2.0.0\n"


def make_ctx(globs=("libz.so*",)) -> ScanContext:
    ctx = ScanContext(ast=AffectedAST(cve_id="CVE-2020-0001", nodes=[]), config=ConfigModel())
    object.__setattr__(ctx, "fingerprints", lambda kind: list(globs) if kind == "shared_lib" else [])
    return ctx


def tar_bytes(entries) -> bytes:
    """entries: (name, bytes | ('symlink', target) | ('hardlink', target))."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, content in entries:
            ti = tarfile.TarInfo(name)
            if isinstance(content, tuple):
                ti.type = tarfile.SYMTYPE if content[0] == "symlink" else tarfile.LNKTYPE
                ti.linkname = content[1]
                tf.addfile(ti)
            else:
                ti.size = len(content)
                tf.addfile(ti, io.BytesIO(content))
    return buf.getvalue()


def docker_save(path: Path, layers: list[bytes]) -> tuple[str, list[str]]:
    diff_ids = ["sha256:" + hashlib.sha256(layer).hexdigest() for layer in layers]
    config = json.dumps({"rootfs": {"type": "layers", "diff_ids": diff_ids}}).encode()
    cfg_hex = hashlib.sha256(config).hexdigest()
    manifest = [{"Config": f"{cfg_hex}.json", "RepoTags": ["x:1"], "Layers": [f"l{i}/layer.tar" for i in range(len(layers))]}]
    entries = [(f"{cfg_hex}.json", config), ("manifest.json", json.dumps(manifest).encode())]
    entries += [(f"l{i}/layer.tar", layer) for i, layer in enumerate(layers)]
    path.write_bytes(tar_bytes(entries))
    return "sha256:" + cfg_hex, diff_ids


def test_docker_save_inventory_and_digests(tmp_path):
    l0 = tar_bytes([("var/lib/dpkg/status", DPKG.encode()), ("usr/lib/libz.so.1.2.11", b"x")])
    l1 = tar_bytes([("app/requirements.txt", REQS.encode()), ("lib/apk/db/installed", APK.encode())])
    img, diffs = docker_save(tmp_path / "i.tar", [l0, l1])
    out = ImageScanner().scan(Target(id="i", kind="image", params={"path": str(tmp_path / "i.tar")}), make_ctx())
    assert out.status == "scanned", out.reason
    by = {i.name: i for i in out.items}
    assert set(by) >= {"bash", "requests", "musl", "busybox", "libz.so.1.2.11"}
    assert "gone" not in by
    assert by["bash"].purl == "pkg:deb/bash@5.1-6" and by["bash"].layer_digest == diffs[0]
    assert by["bash"].location == "/var/lib/dpkg/status"
    assert by["requests"].layer_digest == diffs[1] and by["requests"].location == "/app/requirements.txt"
    assert by["musl"].ecosystem == "apk"
    assert by["libz.so.1.2.11"].layer_digest == diffs[0]
    assert all(i.image_digest == img for i in out.items)


def test_later_layer_overrides_and_whiteout(tmp_path):
    l0 = tar_bytes([("var/lib/dpkg/status", DPKG.encode()), ("app/requirements.txt", REQS.encode())])
    newer = DPKG.replace("5.1-6", "5.2-1")
    l1 = tar_bytes([("var/lib/dpkg/status", newer.encode()), ("app/.wh.requirements.txt", b"")])
    _, diffs = docker_save(tmp_path / "i.tar", [l0, l1])
    out = ImageScanner().scan(Target(id="i", kind="image", params={"path": str(tmp_path / "i.tar")}), make_ctx(()))
    by = {i.name: i for i in out.items}
    assert by["bash"].version == "5.2-1" and by["bash"].layer_digest == diffs[1]
    assert "requests" not in by


def test_path_traversal_and_escaping_links_skipped(tmp_path):
    outside = tmp_path / "evil.txt"
    layer = tar_bytes([
        ("../evil.txt", b"x"), ("/abs/evil", b"x"), ("a/../../evil2", b"x"),
        ("app/link", ("symlink", "../../../etc/passwd")), ("app/hl", ("hardlink", "../x")),
        ("var/lib/dpkg/status", DPKG.encode()),
    ])
    docker_save(tmp_path / "i.tar", [layer])
    out = ImageScanner().scan(Target(id="i", kind="image", params={"path": str(tmp_path / "i.tar")}), make_ctx(()))
    assert out.status == "scanned"
    assert not outside.exists()
    assert any("'../evil.txt'" in w for w in out.warnings)
    assert any("'/abs/evil'" in w for w in out.warnings)
    assert any("app/link" in w for w in out.warnings)
    assert any("app/hl" in w for w in out.warnings)
    assert {i.name for i in out.items} == {"bash"}


def test_oci_layout_directory(tmp_path):
    layer = tar_bytes([("var/lib/dpkg/status", DPKG.encode())])
    ldig = hashlib.sha256(layer).hexdigest()
    manifest = json.dumps({"layers": [{"digest": f"sha256:{ldig}"}]}).encode()
    mdig = hashlib.sha256(manifest).hexdigest()
    blobs = tmp_path / "blobs" / "sha256"
    blobs.mkdir(parents=True)
    (blobs / ldig).write_bytes(layer)
    (blobs / mdig).write_bytes(manifest)
    (tmp_path / "index.json").write_text(json.dumps({"manifests": [{"digest": f"sha256:{mdig}"}]}))
    out = ImageScanner().scan(Target(id="i", kind="image", params={"path": str(tmp_path)}), make_ctx(()))
    assert out.status == "scanned", out.reason
    (item,) = out.items
    assert item.image_digest == f"sha256:{mdig}" and item.layer_digest == f"sha256:{ldig}"


def test_registry_ref_uses_injected_fetcher_and_rpm_reader(tmp_path):
    layer = tar_bytes([("var/lib/rpm/rpmdb.sqlite", b"binary")])
    docker_save(tmp_path / "r.tar", [layer])
    seen = []

    def fetch(ref):
        seen.append(ref)
        return tmp_path / "r.tar"

    sc = ImageScanner(registry_fetcher=fetch, rpm_reader=lambda p: "openssl\t3.0.1-2\n")
    out = sc.scan(Target(id="i", kind="image", params={"ref": "reg/x:1", "source": "registry"}), make_ctx(()))
    assert seen == ["reg/x:1"]
    assert [(i.name, i.purl) for i in out.items] == [("openssl", "pkg:rpm/openssl@3.0.1-2")]


def test_rpm_without_reader_warns(tmp_path):
    docker_save(tmp_path / "r.tar", [tar_bytes([("var/lib/rpm/Packages", b"x")])])
    out = ImageScanner().scan(Target(id="i", kind="image", params={"path": str(tmp_path / "r.tar")}), make_ctx(()))
    assert out.status == "scanned" and out.items == []
    assert any("rpm" in w for w in out.warnings)


def test_daemon_unreachable_fails_target():
    def fetch(ref):
        raise ConnectionFailed("Cannot connect to the Docker daemon")

    out = ImageScanner(daemon_fetcher=fetch).scan(Target(id="i", kind="image", params={"ref": "x:1"}), make_ctx())
    assert out.status == "failed" and "Docker daemon" in (out.reason or "")


def test_invalid_inputs_fail(tmp_path):
    sc = ImageScanner()
    assert sc.scan(Target(id="i", kind="image"), make_ctx()).status == "failed"
    bad = tmp_path / "bad.tar"
    bad.write_bytes(b"not a tar")
    assert sc.scan(Target(id="i", kind="image", params={"path": str(bad)}), make_ctx()).status == "failed"
    empty = tmp_path / "e.tar"
    empty.write_bytes(tar_bytes([("hello.txt", b"hi")]))
    assert sc.scan(Target(id="i", kind="image", params={"path": str(empty)}), make_ctx()).status == "failed"


def test_registry_ref_defaults_to_skopeo_fetcher(tmp_path, monkeypatch):
    """With no registry fetcher injected, the default pulls with skopeo into an OCI layout."""
    from cve_sentinel.scanners import registry_common

    layer = tar_bytes([("var/lib/dpkg/status", DPKG.encode())])
    ldig = hashlib.sha256(layer).hexdigest()
    manifest = json.dumps({"layers": [{"digest": f"sha256:{ldig}"}]}).encode()
    mdig = hashlib.sha256(manifest).hexdigest()
    pulled: list[str] = []

    def fake_skopeo(runner=None):
        def fetch(ref, dest):
            pulled.append(ref)
            blobs = dest / "oci" / "blobs" / "sha256"
            blobs.mkdir(parents=True)
            (blobs / ldig).write_bytes(layer)
            (blobs / mdig).write_bytes(manifest)
            (dest / "oci" / "index.json").write_text(json.dumps({"manifests": [{"digest": f"sha256:{mdig}"}]}))
            return dest / "oci"
        return fetch

    monkeypatch.setattr(registry_common, "skopeo_fetcher", fake_skopeo)
    out = ImageScanner().scan(Target(id="i", kind="image", params={"ref": "reg/x:1", "source": "registry"}), make_ctx(()))
    assert out.status == "scanned", out.reason
    assert pulled == ["reg/x:1"] and [i.name for i in out.items] == ["bash"]


def test_default_registry_fetcher_without_skopeo_fails_cleanly(monkeypatch):
    from cve_sentinel.scanners import registry_common
    from cve_sentinel.scanners.hostinv import CommandResult

    monkeypatch.setattr(registry_common, "subprocess_runner",
                        lambda timeout_s=0: (lambda argv: CommandResult("", "not found", 127)))
    out = ImageScanner().scan(Target(id="i", kind="image", params={"ref": "reg/x:1", "source": "registry"}), make_ctx(()))
    assert out.status == "failed" and "skopeo" in (out.reason or "")
