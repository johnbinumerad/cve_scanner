"""Integration tests: cloud scanners driven through ScanEngine with injected fake SDK clients.

Covers Req 11.2, 11.6, 11.7, 12.6, 13.6, 23.7: credential-chain-only access, read-only calls,
denied-operation messages naming operation and target, per-target isolation, K8s digest fan-out
and MissingExtraError install hints. Everything runs offline.
"""
from __future__ import annotations

import hashlib
import io
import json
import sys
import tarfile
import types
from types import SimpleNamespace as NS

import pytest

from cve_sentinel.config.model import ConfigModel
from cve_sentinel.errors import MissingExtraError
from cve_sentinel.model import AffectedEntry, InventoryItem, Target, VersionRange, VulnerabilityModel
from cve_sentinel.scan import ScanEngine, ScanOutcome
from cve_sentinel.scanners import aws as aws_mod
from cve_sentinel.scanners.aws import AwsScanner, aws_scanners
from cve_sentinel.scanners.azure import AzureScanner
from cve_sentinel.scanners.gcp import GcpScanner
from cve_sentinel.scanners.k8s import K8sScanner
from cve_sentinel.scanners.remote import ConnectionFailed
from cve_sentinel.versioning import build_ast

CVE = "CVE-2024-0001"
D1 = "sha256:" + "a" * 64
D2 = "sha256:" + "b" * 64
SECRET = "SuperSecretValue123"


# --------------------------------------------------------------------------- shared helpers

def make_model() -> VulnerabilityModel:
    """openssl < 3.0.5 is affected (deb purl, semver)."""
    return VulnerabilityModel(cve_id=CVE, affected=[AffectedEntry(
        package_name="openssl", purl="pkg:deb/openssl", source="cna",
        versions=[VersionRange(version="0", less_than="3.0.5", status="affected", version_type="semver")],
    )])


def run_engine(targets, scanners, config=None):
    m = make_model()
    return ScanEngine(config or ConfigModel()).run(m, build_ast(m), None, targets, scanners)


def status_of(res, target_id):
    return next(t for t in res.targets if t.target_id == target_id)


def tar_bytes(entries) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in entries:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


DPKG_STATUS = b"Package: openssl\nVersion: 3.0.1\nStatus: install ok installed\n"


def write_docker_image(path) -> None:
    layer = tar_bytes([("var/lib/dpkg/status", DPKG_STATUS)])
    diff = "sha256:" + hashlib.sha256(layer).hexdigest()
    config = json.dumps({"rootfs": {"type": "layers", "diff_ids": [diff]}}).encode()
    cfg = hashlib.sha256(config).hexdigest()
    manifest = [{"Config": f"{cfg}.json", "RepoTags": ["x:1"], "Layers": ["l0/layer.tar"]}]
    path.write_bytes(tar_bytes([(f"{cfg}.json", config), ("manifest.json", json.dumps(manifest).encode()),
                                ("l0/layer.tar", layer)]))


def image_fetcher(calls, fail=()):
    def fetch(ref, dest):
        calls.append(ref)
        if any(f in ref for f in fail):
            raise ConnectionFailed("boom")
        p = dest / "img.tar"
        write_docker_image(p)
        return p
    return fetch


def block_module(monkeypatch, top: str) -> None:
    """Make `import <top>[.sub]` raise ModuleNotFoundError for the duration of the test."""
    for name in [n for n in sys.modules if n == top or n.startswith(top + ".")]:
        monkeypatch.delitem(sys.modules, name)
    monkeypatch.setitem(sys.modules, top, None)


# --------------------------------------------------------------------------- AWS fakes

class ClientError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class FakeSsm:
    def __init__(self, output="", deny=None, managed=True):
        self.output, self.deny, self.managed = output, deny, managed
        self.calls: list[str] = []

    def describe_instance_information(self, **kw):
        self.calls.append("describe_instance_information")
        if self.deny == "describe":
            raise ClientError("AccessDeniedException")
        if not self.managed:
            return {"InstanceInformationList": []}
        return {"InstanceInformationList": [{"InstanceId": kw["Filters"][0]["Values"][0],
                                             "PingStatus": "Online", "PlatformType": "Linux"}]}

    def send_command(self, **kw):
        self.calls.append("send_command")
        if self.deny == "send":
            raise ClientError("AccessDeniedException")
        return {"Command": {"CommandId": "c-1"}}

    def get_command_invocation(self, **kw):
        self.calls.append("get_command_invocation")
        return {"Status": "Success", "StandardOutputContent": self.output, "StandardErrorContent": ""}


class FakeEcr:
    def __init__(self, deny=False):
        self.deny = deny
        self.calls: list[str] = []
        layer = tar_bytes([("var/lib/dpkg/status", DPKG_STATUS)])
        self.layer = layer
        self.ldigest = "sha256:" + hashlib.sha256(layer).hexdigest()
        self.manifest = json.dumps({"schemaVersion": 2, "layers": [{"digest": self.ldigest}]})
        self.mdigest = "sha256:" + hashlib.sha256(self.manifest.encode()).hexdigest()

    def describe_images(self, **kw):
        self.calls.append("describe_images")
        if self.deny:
            raise ClientError("AccessDeniedException")
        return {"imageDetails": [{"imageDigest": self.mdigest, "imagePushedAt": "2024"}]}

    def batch_get_image(self, **kw):
        self.calls.append("batch_get_image")
        return {"images": [{"imageManifest": self.manifest}]}

    def get_download_url_for_layer(self, **kw):
        self.calls.append("get_download_url_for_layer")
        return {"downloadUrl": "https://dl/layer"}


class FakeLambda:
    def __init__(self):
        self.calls: list[str] = []

    def list_functions(self, **kw):
        self.calls.append("list_functions")
        return {"Functions": [{"FunctionName": "f", "Runtime": "python3.12", "PackageType": "Zip"}]}

    def get_function(self, FunctionName):
        self.calls.append("get_function")
        return {"Code": {"Location": "https://z/f"}}


READ_ONLY = ("describe_", "list_", "get_", "batch_get_", "send_command")


def assert_read_only(*fakes):
    for f in fakes:
        assert all(c.startswith(READ_ONLY) for c in f.calls), f.calls


def aws_factory(**clients):
    requests: list[tuple[str, str | None]] = []

    def factory(service, region):
        requests.append((service, region))
        return clients[service]
    factory.requests = requests  # type: ignore[attr-defined]
    return factory


def aws_downloader(url, dest, max_bytes, *, ecr=None):
    dest.write_bytes(ecr.layer if url.endswith("/layer") else b"PK\x05\x06" + b"\0" * 18)


def aws_scanner_set(factory, ecr):
    return aws_scanners(client_factory=factory, sleep=lambda s: None,
                        downloader=lambda u, d, m: aws_downloader(u, d, m, ecr=ecr))


EC2_OUT = "###dpkg\nopenssl\t3.0.1\n###rpm\n###libs\n"


# --------------------------------------------------------------------------- AWS tests

def test_aws_all_kinds_end_to_end_findings_and_read_only():
    ssm, ecr, lam = FakeSsm(output=EC2_OUT), FakeEcr(), FakeLambda()
    factory = aws_factory(ssm=ssm, ecr=ecr, **{"lambda": lam})
    cfg = ConfigModel()
    cfg.cloud.aws_regions = ["us-east-1"]
    targets = [Target(id="ec2", kind="aws-ec2", params={"instance_id": "i-1"}),
               Target(id="img", kind="ecr", params={"repository": "app"}),
               Target(id="fn", kind="lambda")]
    res = run_engine(targets, aws_scanner_set(factory, ecr), cfg)
    assert [t.status for t in res.targets] == ["scanned"] * 3, res.targets
    by_target = {f.target_id: f for f in res.findings}
    assert by_target["ec2"].item_name == "openssl" and by_target["ec2"].status == "affected"
    assert by_target["img"].evidence["image_digest"] == ecr.mdigest
    assert by_target["img"].evidence["layer_digest"] == ecr.ldigest
    assert "fn" not in by_target  # the lambda runtime is not an affected package
    assert {r for _, r in factory.requests} == {"us-east-1"}
    assert_read_only(ssm, ecr, lam)


def test_aws_uses_default_credential_chain_only(monkeypatch):
    created: list[tuple[str, dict]] = []
    fake_boto3 = types.ModuleType("boto3")
    fake_boto3.client = lambda service, **kw: created.append((service, kw)) or FakeSsm(output=EC2_OUT)  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "boto3", fake_boto3)
    cfg = ConfigModel()
    cfg.cloud.aws_regions = ["eu-west-1"]
    res = run_engine([Target(id="ec2", kind="aws-ec2", params={"instance_id": "i-1"})],
                     [AwsScanner("aws-ec2", sleep=lambda s: None)], cfg)
    assert status_of(res, "ec2").status == "scanned"
    assert created == [("ssm", {"region_name": "eu-west-1"})]  # no keys, profile or token passed


@pytest.mark.parametrize("key", ["aws_access_key_id", "aws_secret_access_key", "session_token", "profile", "password"])
def test_aws_inline_credentials_rejected_without_client_or_leak(key):
    factory = aws_factory(ssm=FakeSsm())
    res = run_engine([Target(id="ec2", kind="aws-ec2", params={"instance_id": "i-1", key: SECRET})],
                     aws_scanner_set(factory, FakeEcr()))
    st = status_of(res, "ec2")
    assert st.status == "failed" and factory.requests == []
    assert SECRET not in (st.reason or "") and SECRET not in res.model_dump_json()


@pytest.mark.parametrize("which,action", [("describe", "ssm:DescribeInstanceInformation"),
                                          ("send", "ssm:SendCommand")])
def test_aws_denied_names_operation_and_target_and_is_isolated(which, action):
    cfg = ConfigModel()
    cfg.cloud.aws_regions = ["us-east-1"]
    ecr = FakeEcr()
    factory = aws_factory(ssm=FakeSsm(deny=which), ecr=ecr)
    res = run_engine([Target(id="ec2", kind="aws-ec2", params={"instance_id": "i-1"}),
                      Target(id="img", kind="ecr", params={"repository": "app"})],
                     aws_scanner_set(factory, ecr), cfg)
    bad = status_of(res, "ec2")
    assert bad.status == "failed" and action in bad.reason and "i-1" in bad.reason
    assert status_of(res, "img").status == "scanned"  # sibling target unaffected
    assert any(f.target_id == "img" for f in res.findings)


def test_aws_ecr_and_lambda_denied_messages():
    ecr = FakeEcr(deny=True)

    class DeniedLambda(FakeLambda):
        def list_functions(self, **kw):
            raise ClientError("AccessDenied")
    factory = aws_factory(ecr=ecr, **{"lambda": DeniedLambda()})
    res = run_engine([Target(id="img", kind="ecr", params={"repository": "app"}),
                      Target(id="fn", kind="lambda")], aws_scanner_set(factory, ecr))
    img, fn = status_of(res, "img"), status_of(res, "fn")
    assert img.status == "failed" and "ecr:DescribeImages" in img.reason and "app" in img.reason
    assert fn.status == "failed" and "lambda:ListFunctions" in fn.reason


def test_aws_unmanaged_instance_skipped_reported():
    factory = aws_factory(ssm=FakeSsm(managed=False))
    res = run_engine([Target(id="ec2", kind="aws-ec2", params={"instance_id": "i-1"})],
                     aws_scanner_set(factory, FakeEcr()))
    st = status_of(res, "ec2")
    assert st.status == "skipped" and "not managed by AWS Systems Manager" in st.reason


# --------------------------------------------------------------------------- Azure fakes

class HttpError(Exception):
    status_code = 403


def vm(name, rg="rg1"):
    return NS(name=name, id=f"/subscriptions/s1/resourceGroups/{rg}/providers/Microsoft.Compute/virtualMachines/{name}",
              storage_profile=NS(os_disk=NS(os_type=NS(value="Linux"))))


class FakeVms:
    def __init__(self, vms, fail=None):
        self.vms, self.fail = vms, fail or {}
        self.calls: list[str] = []

    def list_all(self):
        self.calls.append("list_all")
        return iter(self.vms)

    def list(self, rg):
        self.calls.append("list")
        return iter(self.vms)

    def get(self, rg, name, expand=None):
        self.calls.append("get")
        return next(v for v in self.vms if v.name == name)

    def begin_run_command(self, rg, name, params):
        self.calls.append("begin_run_command")
        if name in self.fail:
            raise self.fail[name]
        script = params["script"][0]
        out = ("[stdout]\nopenssl\t3.0.1\n__CVES_RC=0\n[stderr]\n" if "dpkg-query" in script
               else "[stdout]\n__CVES_RC=127\n[stderr]\n")
        res = NS(value=[NS(code="ComponentStatus/StdOut/succeeded", message=out),
                        NS(code="ComponentStatus/StdErr/succeeded", message="")])
        return NS(result=lambda: res)


class FakeAcr:
    def __init__(self, repos, deny_repo=None):
        self.repos, self.deny_repo = repos, deny_repo

    def list_repository_names(self):
        return iter(self.repos)

    def list_manifest_digests(self, repo):
        if repo == self.deny_repo:
            raise HttpError("denied")
        return iter([f"sha256:{repo}1"])


# --------------------------------------------------------------------------- Azure tests

def test_azure_vm_and_acr_via_registrations_end_to_end():
    vms, calls = FakeVms([vm("a"), vm("b")]), []
    sc = AzureScanner(compute_factory=lambda sub: NS(virtual_machines=vms),
                      acr_factory=lambda login: FakeAcr(["r1"]), image_fetcher=image_fetcher(calls))
    res = run_engine([Target(id="vms", kind="azure-vm", params={"subscription": "s1"}),
                      Target(id="reg", kind="acr", params={"registry": "myreg"})], sc.registrations())
    assert [t.status for t in res.targets] == ["scanned", "scanned"], res.targets
    vm_findings = [f for f in res.findings if f.target_id == "vms"]
    assert {f.location for f in vm_findings} == {"a:dpkg", "b:dpkg"}
    acr = [f for f in res.findings if f.target_id == "reg"]
    assert acr and acr[0].evidence["image_digest"] == "sha256:r11"
    assert calls == ["myreg.azurecr.io/r1@sha256:r11"]
    assert set(vms.calls) <= {"list_all", "begin_run_command"}  # read-only listing + run command


def test_azure_denied_names_operation_and_target_and_isolates_per_vm_and_target():
    vms = FakeVms([vm("good"), vm("bad")], fail={"bad": HttpError("x")})
    sc = AzureScanner(compute_factory=lambda sub: NS(virtual_machines=vms),
                      acr_factory=lambda login: FakeAcr(["x", "y"], deny_repo="x"),
                      image_fetcher=image_fetcher([]))
    res = run_engine([Target(id="vms", kind="azure-vm", params={"subscription": "s1"}),
                      Target(id="reg", kind="acr", params={"registry": "myreg"})], sc.registrations())
    st = status_of(res, "vms")
    assert st.status == "scanned" and any(f.target_id == "vms" for f in res.findings)
    warn = [w for w in res.warnings if "access denied" in w and "vms" in w]
    assert warn and "runCommand/action" in warn[0] and "azure-vm s1/rg1/bad" in warn[0]
    assert any("manifests/read" in w and "myreg.azurecr.io/x" in w for w in res.warnings)
    assert any(f.target_id == "reg" for f in res.findings)  # repo y still scanned


def test_azure_all_vms_denied_fails_target_only():
    vms = FakeVms([vm("a")], fail={"a": HttpError("x")})
    sc = AzureScanner(compute_factory=lambda sub: NS(virtual_machines=vms))
    local = types.SimpleNamespace(kind="local", scan=lambda t, c: ScanOutcome("scanned", [InventoryItem(
        name="openssl", version="3.0.1", purl="pkg:deb/openssl@3.0.1", location="/x")]))
    res = run_engine([Target(id="vms", kind="azure-vm", params={"subscription": "s1"}),
                      Target(id="l", kind="local")], {**sc.registrations(), "local": local})
    st = status_of(res, "vms")
    assert st.status == "failed" and "access denied" in st.reason and "azure-vm s1/rg1/a" in st.reason
    assert status_of(res, "l").status == "scanned" and res.findings[0].target_id == "l"


def test_azure_credentials_rejected_through_engine():
    sc = AzureScanner(compute_factory=lambda sub: NS(virtual_machines=FakeVms([])))
    res = run_engine([Target(id="vms", kind="azure-vm", params={"subscription": "s1", "secret": SECRET})],
                     sc.registrations())
    st = status_of(res, "vms")
    assert st.status == "failed" and SECRET not in (st.reason or "")






def test_azure_client_secret_param_should_be_rejected():
    sc = AzureScanner(compute_factory=lambda sub: NS(virtual_machines=FakeVms([])))
    res = run_engine([Target(id="vms", kind="azure-vm", params={"subscription": "s1", "client_secret": SECRET})],
                     sc.registrations())
    assert status_of(res, "vms").status == "failed"


# --------------------------------------------------------------------------- GCP fakes/tests

class Denied(Exception):
    pass


Denied.__name__ = "PermissionDenied"


def apt(name, version):
    return NS(installed_package=NS(apt_package=NS(package_name=name, version=version)))


class FakeOsConfig:
    def __init__(self, inventories, deny=()):
        self.inventories, self.deny = inventories, deny
        self.calls: list[str] = []

    def get_inventory(self, name):
        self.calls.append("get_inventory")
        if any(d in name for d in self.deny):
            raise Denied("no")
        return self.inventories[name]

    def list_inventories(self, parent):
        self.calls.append("list_inventories")
        return iter(self.inventories.values())


class FakeAr:
    def __init__(self, deny_repo=None):
        self.deny_repo = deny_repo

    def list_repositories(self, parent):
        return iter([f"{parent}/repositories/a", f"{parent}/repositories/b"])

    def list_docker_image_uris(self, repo):
        if repo.endswith(self.deny_repo or "\0"):
            raise Denied("no")
        n = repo.rsplit("/", 1)[1]
        return iter([f"us-docker.pkg.dev/p/{n}/img@sha256:{n}1"])


def test_gcp_gce_and_ar_registrations_end_to_end_with_isolation():
    n1 = "projects/p/locations/z/instances/vm1/inventory"
    osc = FakeOsConfig({n1: NS(name=n1, items={"0": apt("openssl", "3.0.2")})}, deny=("vm2",))
    calls: list[str] = []
    sc = GcpScanner(osconfig_factory=lambda: osc, artifact_registry_factory=lambda: FakeAr(deny_repo="b"),
                    image_fetcher=image_fetcher(calls))
    res = run_engine([Target(id="vm1", kind="gcp-gce", params={"project": "p", "zone": "z", "instance": "vm1"}),
                      Target(id="vm2", kind="gcp-gce", params={"project": "p", "zone": "z", "instance": "vm2"}),
                      Target(id="ar", kind="gcp-ar", params={"project": "p", "location": "us"})],
                     sc.registrations())
    s1, s2, s3 = (status_of(res, i) for i in ("vm1", "vm2", "ar"))
    assert s1.status == "scanned" and s3.status == "scanned"
    assert s2.status == "failed"
    assert "osconfig.inventories.get" in s2.reason and "gcp-gce p/z/vm2" in s2.reason and "access denied" in s2.reason
    assert any("artifactregistry.dockerimages.list" in w and "access denied" in w for w in res.warnings)
    assert {f.target_id for f in res.findings} == {"vm1", "ar"}
    assert calls == ["us-docker.pkg.dev/p/a/img@sha256:a1"]
    assert set(osc.calls) <= {"get_inventory", "list_inventories"}


def test_gcp_project_from_config_and_inline_credentials_rejected():
    n = "projects/cfgp/locations/z/instances/vm1/inventory"
    osc = FakeOsConfig({n: NS(name=n, items={"0": apt("openssl", "3.0.2")})})
    sc = GcpScanner(osconfig_factory=lambda: osc)
    cfg = ConfigModel(cloud={"gcp_projects": "cfgp"})
    res = run_engine([Target(id="v", kind="gcp-gce", params={"zone": "z", "instance": "vm1"}),
                      Target(id="bad", kind="gcp-gce", params={"zone": "z", "token": SECRET})],
                     sc.registrations(), cfg)
    assert status_of(res, "v").status == "scanned" and res.findings[0].target_id == "v"
    bad = status_of(res, "bad")
    assert bad.status == "failed" and SECRET not in (bad.reason or "")


# --------------------------------------------------------------------------- K8s

def pod(ns, name, containers, init=(), ids=None):
    ids = ids or {}
    mk = lambda lst: [NS(name=n, image=i) for n, i in lst]  # noqa: E731
    st = lambda lst: [NS(name=n, image=i, image_id=ids.get(n)) for n, i in lst]  # noqa: E731
    return NS(metadata=NS(namespace=ns, name=name),
              spec=NS(containers=mk(containers), init_containers=mk(init), ephemeral_containers=None),
              status=NS(container_statuses=st(containers), init_container_statuses=st(init),
                        ephemeral_container_statuses=None))


class Forbidden(Exception):
    status = 403


class FakeApi:
    def __init__(self, pods, deny=()):
        self.pods, self.deny = pods, set(deny)
        self.calls: list[tuple[str, str | None]] = []

    def list_pod_for_all_namespaces(self, **kw):
        self.calls.append(("list_pod_for_all_namespaces", None))
        if None in self.deny:
            raise Forbidden()
        return NS(items=self.pods, metadata=NS(_continue=None))

    def list_namespaced_pod(self, namespace, **kw):
        self.calls.append(("list_namespaced_pod", namespace))
        if namespace in self.deny:
            raise Forbidden()
        return NS(items=[p for p in self.pods if p.metadata.namespace == namespace],
                  metadata=NS(_continue=None))


class CountingImageScanner:
    def __init__(self):
        self.refs: list[str] = []

    def scan(self, target, ctx):
        self.refs.append(target.params["ref"])
        return ScanOutcome("scanned", [InventoryItem(name="openssl", version="3.0.1",
                                                     purl="pkg:deb/openssl@3.0.1", location="/var/lib/dpkg/status")])


def test_k8s_fan_out_one_scan_per_digest_findings_per_pod_container():
    pods = [pod("a", "p1", [("app", "r/x:1")], ids={"app": f"r/x@{D1}"}),
            pod("b", "p2", [("app", "r/x:1"), ("side", "r/y:2")], init=[("init", "r/x:1")],
                ids={"app": f"r/x@{D1}", "init": f"r/x@{D1}", "side": f"r/y@{D2}"})]
    api, img = FakeApi(pods), CountingImageScanner()
    res = run_engine([Target(id="cluster", kind="k8s")], [K8sScanner(lambda c: api, img)])
    assert status_of(res, "cluster").status == "scanned"
    assert len(img.refs) == 2  # one image scan per unique digest
    users = {(f.evidence["namespace"], f.evidence["pod"], f.evidence["container"], f.evidence["image_digest"])
             for f in res.findings}
    assert users == {("a", "p1", "app", D1), ("b", "p2", "app", D1), ("b", "p2", "init", D1),
                     ("b", "p2", "side", D2)}
    assert len(res.findings) == 4
    assert api.calls == [("list_pod_for_all_namespaces", None)]


def test_k8s_denied_names_verb_resource_and_partial_namespace_denial_isolated():
    pods = [pod("a", "p1", [("c", "r/x:1")], ids={"c": f"r/x@{D1}"})]
    res = run_engine([Target(id="all", kind="k8s"),
                      Target(id="some", kind="k8s", params={"namespaces": "a,b"})],
                     [K8sScanner(lambda c: FakeApi(pods, deny={None, "b"}), CountingImageScanner())])
    denied = status_of(res, "all")
    assert denied.status == "failed" and "list" in denied.reason and "pods" in denied.reason
    assert "all namespaces" in denied.reason
    assert status_of(res, "some").status == "scanned"
    assert any("'pods' in namespace b" in w for w in res.warnings)
    assert [f.target_id for f in res.findings] == ["some"]


def test_k8s_context_param_reaches_factory_and_inline_credentials_rejected():
    seen: list[str | None] = []
    api = FakeApi([])

    def factory(ctx_name):
        seen.append(ctx_name)
        return api
    sc = K8sScanner(factory, CountingImageScanner())
    res = run_engine([Target(id="k", kind="k8s", params={"context": "prod"}),
                      Target(id="bad", kind="k8s", params={"token": SECRET})], [sc])
    assert seen == ["prod"]  # kubeconfig context only; no inline credentials ever used
    bad = status_of(res, "bad")
    assert bad.status == "failed" and SECRET not in (bad.reason or "")


# --------------------------------------------------------------------------- missing extras

AWS_TARGETS = [Target(id="t", kind="aws-ec2", params={"instance_id": "i-1"}),
               Target(id="t", kind="ecr", params={"repository": "app"}),
               Target(id="t", kind="lambda")]


@pytest.mark.parametrize("target", AWS_TARGETS, ids=lambda t: t.kind)
def test_aws_missing_extra_raises_and_engine_reports_hint(monkeypatch, target):
    block_module(monkeypatch, "boto3")
    sc = AwsScanner(target.kind)
    from cve_sentinel.scan.scanner import ScanContext
    ctx = ScanContext(ast=build_ast(make_model()), config=ConfigModel())
    with pytest.raises(MissingExtraError) as ei:
        sc.scan(target, ctx)
    assert ei.value.group == "aws" and "pip install cve-sentinel[aws]" in str(ei.value)
    st = status_of(run_engine([target], [sc]), "t")
    assert st.status == "failed" and "cve-sentinel[aws]" in st.reason


@pytest.mark.parametrize("target", [
    Target(id="t", kind="azure-vm", params={"subscription": "s"}),
    Target(id="t", kind="acr", params={"registry": "r"}),
], ids=lambda t: t.kind)
def test_azure_missing_extra(monkeypatch, target):
    block_module(monkeypatch, "azure")
    sc = AzureScanner()
    from cve_sentinel.scan.scanner import ScanContext
    ctx = ScanContext(ast=build_ast(make_model()), config=ConfigModel())
    with pytest.raises(MissingExtraError) as ei:
        sc.scan(target, ctx)
    assert "pip install cve-sentinel[azure]" in str(ei.value)
    st = status_of(run_engine([target], sc.registrations()), "t")
    assert st.status == "failed" and "cve-sentinel[azure]" in st.reason


@pytest.mark.parametrize("target", [
    Target(id="t", kind="gcp-gce", params={"project": "p", "zone": "z"}),
    Target(id="t", kind="gcp-ar", params={"project": "p", "location": "us"}),
], ids=lambda t: t.kind)
def test_gcp_missing_extra(monkeypatch, target):
    block_module(monkeypatch, "google")
    sc = GcpScanner()
    from cve_sentinel.scan.scanner import ScanContext
    ctx = ScanContext(ast=build_ast(make_model()), config=ConfigModel())
    with pytest.raises(MissingExtraError) as ei:
        sc.scan(target, ctx)
    assert "pip install cve-sentinel[gcp]" in str(ei.value)
    st = status_of(run_engine([target], sc.registrations()), "t")
    assert st.status == "failed" and "cve-sentinel[gcp]" in st.reason


def test_k8s_missing_extra(monkeypatch):
    block_module(monkeypatch, "kubernetes")
    sc = K8sScanner(image_scanner=CountingImageScanner())
    from cve_sentinel.scan.scanner import ScanContext
    ctx = ScanContext(ast=build_ast(make_model()), config=ConfigModel())
    with pytest.raises(MissingExtraError) as ei:
        sc.scan(Target(id="t", kind="k8s"), ctx)
    assert "pip install cve-sentinel[k8s]" in str(ei.value)
    st = status_of(run_engine([Target(id="t", kind="k8s")], [sc]), "t")
    assert st.status == "failed" and "cve-sentinel[k8s]" in st.reason


def test_missing_extra_in_one_cloud_does_not_abort_others(monkeypatch):
    block_module(monkeypatch, "kubernetes")
    aws = aws_scanner_set(aws_factory(ssm=FakeSsm(output=EC2_OUT)), FakeEcr())
    res = run_engine([Target(id="k", kind="k8s"),
                      Target(id="ec2", kind="aws-ec2", params={"instance_id": "i-1"})],
                     [K8sScanner(image_scanner=CountingImageScanner()), *aws])
    assert status_of(res, "k").status == "failed"
    assert status_of(res, "ec2").status == "scanned" and res.findings
