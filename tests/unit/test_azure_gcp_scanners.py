"""Offline tests for AzureScanner and GcpScanner with mocked SDK clients (Req 12.1-12.6)."""
from __future__ import annotations

import hashlib
import io
import json
import tarfile
from types import SimpleNamespace as NS

import pytest

from cve_sentinel.config.model import ConfigModel
from cve_sentinel.errors import MissingExtraError
from cve_sentinel.model.inventory import Target
from cve_sentinel.scan.scanner import ScanContext
from cve_sentinel.scanners.azure import AzureScanner
from cve_sentinel.scanners.gcp import GcpScanner
from cve_sentinel.scanners.remote import ConnectionFailed, CredentialsError
from cve_sentinel.versioning.ast import AffectedAST

DPKG_OUT = "bash\t5.1-6\n"
IMG_DPKG = "Package: bash\nVersion: 5.1-6\nStatus: install ok installed\n"


def make_ctx(**cloud) -> ScanContext:
    ctx = ScanContext(ast=AffectedAST(cve_id="CVE-2020-0001", nodes=[]),
                      config=ConfigModel(**({"cloud": cloud} if cloud else {})))
    object.__setattr__(ctx, "fingerprints", lambda kind: [])
    return ctx


class Denied(Exception):  # class name matches the SDK's authorization errors
    pass


Denied.__name__ = "PermissionDenied"


class HttpError(Exception):
    status_code = 403


def _tar(entries) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in entries:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def write_image(path) -> None:
    layer = _tar([("var/lib/dpkg/status", IMG_DPKG.encode())])
    diff = "sha256:" + hashlib.sha256(layer).hexdigest()
    config = json.dumps({"rootfs": {"type": "layers", "diff_ids": [diff]}}).encode()
    cfg = hashlib.sha256(config).hexdigest()
    manifest = [{"Config": f"{cfg}.json", "RepoTags": ["x:1"], "Layers": ["l0/layer.tar"]}]
    path.write_bytes(_tar([(f"{cfg}.json", config), ("manifest.json", json.dumps(manifest).encode()),
                           ("l0/layer.tar", layer)]))


def image_fetcher(calls, fail=()):
    def fetch(ref, dest):
        calls.append(ref)
        if any(f in ref for f in fail):
            raise ConnectionFailed("boom")
        p = dest / "img.tar"
        write_image(p)
        return p
    return fetch


# ---------------------------------------------------------------- Azure VMs

def run_result(stdout, stderr=""):
    return NS(value=[NS(code="ComponentStatus/StdOut/succeeded", message=stdout),
                     NS(code="ComponentStatus/StdErr/succeeded", message=stderr)])


class FakeVms:
    def __init__(self, vms, outputs=None, fail=None):
        self.vms, self.outputs, self.fail = vms, outputs or {}, fail or {}
        self.calls: list[tuple] = []

    def list_all(self):
        self.calls.append(("list_all",))
        return iter(self.vms)

    def list(self, rg):
        self.calls.append(("list", rg))
        return iter(v for v in self.vms if f"/resourceGroups/{rg}/" in v.id)

    def get(self, rg, name, expand=None):
        self.calls.append(("get", rg, name))
        return next(v for v in self.vms if v.name == name)

    def begin_run_command(self, rg, name, params):
        self.calls.append(("run", rg, name, params["command_id"]))
        if name in self.fail:
            raise self.fail[name]
        script = params["script"][0]
        if params["command_id"] == "RunPowerShellScript":
            out = self.outputs.get(name, "")
        elif "dpkg-query" in script:
            out = "[stdout]\n" + self.outputs.get(name, DPKG_OUT) + "__CVES_RC=0\n[stderr]\n"
        else:
            out = "[stdout]\n__CVES_RC=127\n[stderr]\n"
        return NS(result=lambda: run_result(out))


def vm(name, rg="rg1", os="Linux"):
    return NS(name=name, id=f"/subscriptions/s1/resourceGroups/{rg}/providers/Microsoft.Compute/virtualMachines/{name}",
              storage_profile=NS(os_disk=NS(os_type=NS(value=os))))


def azure(vms_client, **kw):
    return AzureScanner(compute_factory=lambda sub: NS(virtual_machines=vms_client), **kw)


def test_azure_vm_single_linux_read_only():
    vms = FakeVms([vm("a")])
    out = azure(vms).scan(Target(id="t", kind="azure-vm", params={"subscription": "s1", "resource_group": "rg1", "vm": "a"}), make_ctx())
    assert out.status == "scanned", out.reason
    assert [(i.name, i.version, i.location) for i in out.items] == [("bash", "5.1-6", "a:dpkg")]
    assert {c[0] for c in vms.calls} <= {"get", "run"}
    assert all(c[3] == "RunShellScript" for c in vms.calls if c[0] == "run")


def test_azure_vm_windows_and_pagination_isolation():
    ps = json.dumps([{"DisplayName": "Foo", "DisplayVersion": "1.0"}])
    vms = FakeVms([vm("w", os="Windows"), vm("bad"), vm("ok")], outputs={"w": ps},
                  fail={"bad": HttpError("denied")})
    out = azure(vms).scan(Target(id="t", kind="azure-vm", params={"subscription": "s1"}), make_ctx())
    assert out.status == "scanned"
    assert {i.name for i in out.items} == {"Foo", "bash"}
    denied = [w for w in out.warnings if "access denied" in w]
    assert len(denied) == 1 and "runCommand/action" in denied[0] and "azure-vm s1/rg1/bad" in denied[0]
    assert ("list_all",) in vms.calls


def test_azure_all_denied_fails_with_operation_and_target():
    vms = FakeVms([vm("a")], fail={"a": HttpError("x")})
    out = azure(vms).scan(Target(id="t", kind="azure-vm", params={"subscription": "s1", "resource_group": "rg1"}), make_ctx())
    assert out.status == "failed" and "access denied" in out.reason and "azure-vm s1/rg1/a" in out.reason


def test_azure_list_denied_and_config_subscription_fallback():
    def factory(sub):
        raise Denied("nope")
    out = AzureScanner(compute_factory=factory).scan(
        Target(id="t", kind="azure-vm", params={}), make_ctx(azure_subscriptions="s9"))
    assert out.status == "failed" and "subscription s9" in out.reason and "virtualMachines/read" in out.reason
    assert AzureScanner(compute_factory=factory).scan(Target(id="t", kind="azure-vm"), make_ctx()).status == "failed"


def test_azure_rejects_inline_credentials_and_missing_extra():
    with pytest.raises(CredentialsError):
        azure(FakeVms([])).scan(Target(id="t", kind="azure-vm", params={"password": "x", "subscription": "s"}), make_ctx())
    # Default factory imports lazily; absence gives an install hint.
    import sys
    saved = {k: sys.modules.pop(k) for k in list(sys.modules) if k.startswith("azure")}
    sys.modules["azure"] = None  # type: ignore[assignment]  # makes imports raise ModuleNotFoundError
    try:
        with pytest.raises(MissingExtraError) as ei:
            AzureScanner().scan(Target(id="t", kind="azure-vm", params={"subscription": "s"}), make_ctx())
        assert "pip install cve-sentinel[azure]" in str(ei.value)
    finally:
        sys.modules.pop("azure", None)
        sys.modules.update(saved)


# ---------------------------------------------------------------- ACR

class FakeAcr:
    def __init__(self, repos, fail_repo=None):
        self.repos, self.fail_repo, self.calls = repos, fail_repo, []

    def list_repository_names(self):
        self.calls.append("repos")
        return iter(self.repos)

    def list_manifest_digests(self, repo):
        self.calls.append(repo)
        if repo == self.fail_repo:
            raise HttpError("denied")
        return iter([f"sha256:{repo}1", f"sha256:{repo}2"])


def test_acr_scans_all_repos_with_manifest_digests_and_isolates_failures():
    calls: list[str] = []
    acr = FakeAcr(["r1", "bad", "r2"], fail_repo="bad")
    sc = AzureScanner(acr_factory=lambda login: acr, image_fetcher=image_fetcher(calls, fail=("r2@sha256:r22",)))
    out = sc.scan(Target(id="reg", kind="acr", params={"registry": "myreg"}), make_ctx())
    assert out.status == "scanned", out.reason
    assert calls == ["myreg.azurecr.io/r1@sha256:r11", "myreg.azurecr.io/r1@sha256:r12", "myreg.azurecr.io/r2@sha256:r21", "myreg.azurecr.io/r2@sha256:r22"]
    assert {i.image_digest for i in out.items} == {"sha256:r11", "sha256:r12", "sha256:r21"}
    assert all(i.layer_digest and i.name == "bash" for i in out.items)
    assert any("pull image" in w and "r2@sha256:r22" in w for w in out.warnings)


def test_acr_all_fail_and_missing_registry():
    sc = AzureScanner(acr_factory=lambda login: FakeAcr(["x"]), image_fetcher=image_fetcher([], fail=("x",)))
    out = sc.scan(Target(id="reg", kind="acr", params={"registry": "a.azurecr.io", "repository": "x"}), make_ctx())
    assert out.status == "failed"
    assert sc.scan(Target(id="reg", kind="acr"), make_ctx()).status == "failed"


def test_acr_listing_denied_reports_operation():
    class Boom(FakeAcr):
        def list_repository_names(self):
            raise Denied("no")
    out = AzureScanner(acr_factory=lambda login: Boom([]), image_fetcher=image_fetcher([])).scan(
        Target(id="reg", kind="acr", params={"registry": "r.azurecr.io"}), make_ctx())
    assert out.status == "failed" and "access denied" in out.reason and "reg" in out.reason


# ---------------------------------------------------------------- GCP

def pkg(**fields):
    return NS(installed_package=NS(**fields))


def inventory(name, entries):
    return NS(name=name, items={str(i): e for i, e in enumerate(entries)})


class FakeOsConfig:
    def __init__(self, inventories=None, deny=()):
        self.inventories, self.deny, self.calls = inventories or {}, deny, []

    def get_inventory(self, name):
        self.calls.append(("get", name))
        if any(d in name for d in self.deny):
            raise Denied("no")
        return self.inventories[name]

    def list_inventories(self, parent):
        self.calls.append(("list", parent))
        return iter(self.inventories.values())


APT = pkg(apt_package=NS(package_name="openssl", version="3.0.2"))
YUM = pkg(yum_package=NS(package_name="zlib", version="1.2.11-1"))
WIN = pkg(windows_application=NS(display_name="Foo", display_version="2.0"))
EMPTY = pkg(apt_package=NS(package_name="", version=""))


def test_gce_single_instance_inventory():
    name = "projects/p/locations/z/instances/vm1/inventory"
    osc = FakeOsConfig({name: inventory(name, [APT, YUM, WIN, EMPTY, APT])})
    out = GcpScanner(osconfig_factory=lambda: osc).scan(
        Target(id="t", kind="gcp-gce", params={"project": "p", "zone": "z", "instance": "vm1"}), make_ctx())
    assert out.status == "scanned", out.reason
    got = {(i.name, i.version, i.ecosystem, i.purl) for i in out.items}
    assert got == {("openssl", "3.0.2", "deb", "pkg:deb/openssl@3.0.2"),
                   ("zlib", "1.2.11-1", "rpm", "pkg:rpm/zlib@1.2.11-1"),
                   ("Foo", "2.0", "windows", None)}
    assert osc.calls == [("get", name)]
    assert all(i.location == "vm1:os-config" for i in out.items)


def test_gce_list_zone_isolates_and_config_project_fallback():
    n1, n2 = "projects/p/locations/z/instances/1/inventory", "projects/p/locations/z/instances/2/inventory"
    osc = FakeOsConfig({n1: inventory(n1, [APT]), n2: inventory(n2, [])})
    out = GcpScanner(osconfig_factory=lambda: osc).scan(
        Target(id="t", kind="gcp-gce", params={"zone": "z"}), make_ctx(gcp_projects="p"))
    assert out.status == "scanned"
    assert osc.calls == [("list", "projects/p/locations/z/instances/-")]
    assert [i.name for i in out.items] == ["openssl"]
    assert any(w.startswith("2:") and "OS Config" in w for w in out.warnings)


def test_gce_denied_reports_operation_and_target():
    osc = FakeOsConfig(deny=("vm1",))
    out = GcpScanner(osconfig_factory=lambda: osc).scan(
        Target(id="t", kind="gcp-gce", params={"project": "p", "zone": "z", "instance": "vm1"}), make_ctx())
    assert out.status == "failed"
    assert "access denied" in out.reason and "osconfig.inventories.get" in out.reason and "gcp-gce p/z/vm1" in out.reason


def test_gce_param_validation():
    sc = GcpScanner(osconfig_factory=lambda: FakeOsConfig())
    assert sc.scan(Target(id="t", kind="gcp-gce", params={"zone": "z"}), make_ctx()).status == "failed"
    assert sc.scan(Target(id="t", kind="gcp-gce", params={"project": "p"}), make_ctx()).status == "failed"
    with pytest.raises(CredentialsError):
        sc.scan(Target(id="t", kind="gcp-gce", params={"token": "x", "project": "p", "zone": "z"}), make_ctx())


def test_gcp_missing_extra_install_hint():
    import sys
    saved = {k: sys.modules.pop(k) for k in list(sys.modules) if k.startswith("google")}
    sys.modules["google"] = None  # type: ignore[assignment]
    try:
        with pytest.raises(MissingExtraError) as ei:
            GcpScanner().scan(Target(id="t", kind="gcp-gce", params={"project": "p", "zone": "z"}), make_ctx())
        assert "pip install cve-sentinel[gcp]" in str(ei.value)
    finally:
        sys.modules.pop("google", None)
        sys.modules.update(saved)


class FakeAr:
    def __init__(self, deny_repo=None, deny_list=False):
        self.deny_repo, self.deny_list, self.calls = deny_repo, deny_list, []

    def list_repositories(self, parent):
        self.calls.append(parent)
        if self.deny_list:
            raise Denied("no")
        return iter([f"{parent}/repositories/a", f"{parent}/repositories/b"])

    def list_docker_image_uris(self, repo):
        if repo.endswith(self.deny_repo or "\0"):
            raise Denied("no")
        n = repo.rsplit("/", 1)[1]
        return iter([f"us-docker.pkg.dev/p/{n}/img@sha256:{n}1", "us-docker.pkg.dev/p/nodigest"])


def test_gcp_ar_scans_images_with_digests_and_isolates_repo_denial():
    calls: list[str] = []
    ar = FakeAr(deny_repo="b")
    out = GcpScanner(artifact_registry_factory=lambda: ar, image_fetcher=image_fetcher(calls)).scan(
        Target(id="ar", kind="gcp-ar", params={"project": "p", "location": "us"}), make_ctx())
    assert out.status == "scanned", out.reason
    assert calls == ["us-docker.pkg.dev/p/a/img@sha256:a1"]
    assert [i.image_digest for i in out.items] == ["sha256:a1"]
    assert any("artifactregistry.dockerimages.list" in w and "access denied" in w for w in out.warnings)


def test_gcp_ar_listing_denied_fails_and_named_repository():
    sc = GcpScanner(artifact_registry_factory=lambda: FakeAr(deny_list=True), image_fetcher=image_fetcher([]))
    out = sc.scan(Target(id="ar", kind="gcp-ar", params={"project": "p", "location": "us"}), make_ctx())
    assert out.status == "failed" and "artifactregistry.repositories.list" in out.reason
    ar = FakeAr()
    calls: list[str] = []
    out = GcpScanner(artifact_registry_factory=lambda: ar, image_fetcher=image_fetcher(calls)).scan(
        Target(id="ar", kind="gcp-ar", params={"project": "p", "location": "us", "repository": "b"}), make_ctx())
    assert out.status == "scanned" and ar.calls == [] and calls == ["us-docker.pkg.dev/p/b/img@sha256:b1"]


def test_registrations_cover_both_kinds():
    assert set(AzureScanner().registrations()) == {"azure-vm", "acr"}
    assert set(GcpScanner().registrations()) == {"gcp-gce", "gcp-ar"}
