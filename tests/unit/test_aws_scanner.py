"""Offline tests for AwsScanner using fake boto3-style clients (Req 11.1-11.7)."""
from __future__ import annotations

import hashlib
import io
import json
import tarfile
import zipfile
from pathlib import Path

import pytest

from cve_sentinel.config.model import ConfigModel
from cve_sentinel.errors import MissingExtraError
from cve_sentinel.model.inventory import Target
from cve_sentinel.scan.scanner import ScanContext
from cve_sentinel.scanners import aws as aws_mod
from cve_sentinel.scanners.aws import AwsScanner, aws_scanners
from cve_sentinel.versioning.ast import AffectedAST

DIGEST_RE = "sha256:"


class FakeClientError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


def make_ctx(regions=(), globs=()) -> ScanContext:
    cfg = ConfigModel()
    cfg.cloud.aws_regions = list(regions)
    ctx = ScanContext(ast=AffectedAST(cve_id="CVE-2020-0001", nodes=[]), config=cfg)
    object.__setattr__(ctx, "fingerprints", lambda kind: list(globs) if kind == "shared_lib" else [])
    return ctx


class Factory:
    """Records (service, region) requests and every API call made (read-only check)."""

    def __init__(self, **clients):
        self.clients = clients
        self.requests: list[tuple[str, str | None]] = []

    def __call__(self, service, region):
        self.requests.append((service, region))
        c = self.clients[service]
        return c(region) if callable(c) and not hasattr(c, "calls") else c


class Fake:
    def __init__(self):
        self.calls: list[str] = []

    def _rec(self, name):
        self.calls.append(name)


SAFE_PREFIXES = ("describe_", "list_", "get_", "batch_get_", "send_command")


def assert_read_only(fake):
    assert all(c.startswith(SAFE_PREFIXES) for c in fake.calls), fake.calls


class FakeSsm(Fake):
    def __init__(self, managed=True, ping="Online", platform="Linux", output="", status="Success",
                 deny=None, pending=0):
        super().__init__()
        self.managed, self.ping, self.platform = managed, ping, platform
        self.output, self.status, self.deny, self.pending = output, status, deny, pending
        self.sent: list[dict] = []
        self.pages = 0

    def describe_instance_information(self, **kw):
        self._rec("describe_instance_information")
        if self.deny == "describe":
            raise FakeClientError("AccessDeniedException")
        if not self.managed:
            return {"InstanceInformationList": []}
        # two pages to exercise pagination
        if not kw.get("NextToken"):
            return {"InstanceInformationList": [{"InstanceId": "i-other", "PingStatus": "Online"}],
                    "NextToken": "t1"}
        return {"InstanceInformationList": [{"InstanceId": "i-1", "PingStatus": self.ping,
                                             "PlatformType": self.platform}]}

    def send_command(self, **kw):
        self._rec("send_command")
        if self.deny == "send":
            raise FakeClientError("AccessDeniedException")
        self.sent.append(kw)
        return {"Command": {"CommandId": "c-1"}}

    def get_command_invocation(self, **kw):
        self._rec("get_command_invocation")
        if self.pending > 0:
            self.pending -= 1
            raise FakeClientError("InvocationDoesNotExist")
        return {"Status": self.status, "StandardOutputContent": self.output,
                "StandardErrorContent": "boom"}


LINUX_OUT = "###dpkg\nbash\t5.1-6\n###rpm\nopenssl\t3.0.1-1\n###libs\n/usr/lib/libz.so.1.2.11\n"


def ec2(f, regions=(), **params):
    sc = AwsScanner("aws-ec2", client_factory=f, sleep=lambda s: None)
    return sc.scan(Target(id="t", kind="aws-ec2", params={"instance_id": "i-1", **params}), make_ctx(regions, ("libz.so*",)))


def test_ec2_linux_inventory_via_ssm_paginated_and_read_only():
    ssm = FakeSsm(output=LINUX_OUT, pending=1)
    out = ec2(Factory(ssm=ssm), regions=["us-east-1"])
    assert out.status == "scanned"
    names = {i.name: i for i in out.items}
    assert {"bash", "openssl", "libz.so.1.2.11"} <= set(names)
    assert names["bash"].version == "5.1-6" and names["bash"].location.startswith("aws-ec2:i-1")
    assert ssm.calls.count("describe_instance_information") == 2  # pagination
    cmd = ssm.sent[0]
    assert cmd["DocumentName"] == "AWS-RunShellScript"
    script = cmd["Parameters"]["commands"][0]
    assert "dpkg-query" in script and "libz.so*" in script
    for bad in ("rm ", "chmod", " >", "kill", "install "):
        assert bad not in script
    assert_read_only(ssm)


def test_ec2_windows_uses_powershell_registry_query():
    out_json = json.dumps([{"DisplayName": "7-Zip", "DisplayVersion": "19.0"}])
    ssm = FakeSsm(platform="Windows", output=out_json)
    out = ec2(Factory(ssm=ssm))
    assert out.status == "scanned" and out.items[0].name == "7-Zip"
    assert ssm.sent[0]["DocumentName"] == "AWS-RunPowerShellScript"


def test_ec2_unmanaged_instance_is_skipped_with_reason():
    out = ec2(Factory(ssm=FakeSsm(managed=False)), regions=["eu-west-1"])
    assert out.status == "skipped" and "not managed by AWS Systems Manager" in out.reason
    assert "eu-west-1" in out.reason


def test_ec2_offline_instance_skipped():
    out = ec2(Factory(ssm=FakeSsm(ping="ConnectionLost")))
    assert out.status == "skipped" and "ConnectionLost" in out.reason


@pytest.mark.parametrize("which,action", [("describe", "ssm:DescribeInstanceInformation"),
                                          ("send", "ssm:SendCommand")])
def test_ec2_access_denied_reports_action_and_target(which, action):
    out = ec2(Factory(ssm=FakeSsm(deny=which)), regions=["us-east-1"])
    assert out.status == "failed"
    assert action in out.reason and "i-1" in out.reason


def test_ec2_failed_command_and_missing_param():
    out = ec2(Factory(ssm=FakeSsm(status="Failed")))
    assert out.status == "failed" and "Failed" in out.reason
    sc = AwsScanner("aws-ec2", client_factory=Factory(ssm=FakeSsm()))
    assert sc.scan(Target(id="t", kind="aws-ec2"), make_ctx()).status == "failed"


def test_regions_from_config_and_param_override():
    f = Factory(ssm=FakeSsm(managed=False))
    ec2(f, regions=["us-east-1", "us-west-2"])
    assert [r for _, r in f.requests] == ["us-east-1", "us-west-2"]
    f2 = Factory(ssm=FakeSsm(managed=False))
    ec2(f2, regions=["us-east-1"], region="ap-south-1")
    assert [r for _, r in f2.requests] == ["ap-south-1"]


@pytest.mark.parametrize("key", ["aws_access_key_id", "profile", "session_token", "password"])
def test_credentials_in_params_rejected_and_no_client_created(key):
    f = Factory(ssm=FakeSsm())
    out = ec2(f, **{key: "x"})
    assert out.status == "failed" and f.requests == []


def test_default_factory_without_boto3_raises_missing_extra(monkeypatch):
    def boom(module, extra):
        raise MissingExtraError(extra, module)

    monkeypatch.setattr(aws_mod, "lazy_import", boom)
    with pytest.raises(MissingExtraError) as ei:
        aws_mod.default_client_factory("ssm", None)
    assert ei.value.group == "aws"


# --- ECR ------------------------------------------------------------------

def tar_bytes(entries) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, content in entries:
            ti = tarfile.TarInfo(name)
            ti.size = len(content)
            tf.addfile(ti, io.BytesIO(content))
    return buf.getvalue()


DPKG = b"Package: bash\nVersion: 5.1-6\nStatus: install ok installed\n"


class FakeEcr(Fake):
    def __init__(self, layers: list[bytes], deny=None, repo_missing=False):
        super().__init__()
        self.layers = layers
        self.deny, self.repo_missing = deny, repo_missing
        self.digests = ["sha256:" + hashlib.sha256(b).hexdigest() for b in layers]
        self.manifest = json.dumps({
            "schemaVersion": 2,
            "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
            "layers": [{"digest": d} for d in self.digests]})
        self.mdigest = "sha256:" + hashlib.sha256(self.manifest.encode()).hexdigest()
        self.urls = {f"https://dl/{d}": b for d, b in zip(self.digests, layers)}

    def describe_images(self, **kw):
        self._rec("describe_images")
        if self.deny:
            raise FakeClientError("AccessDeniedException")
        if self.repo_missing:
            raise FakeClientError("RepositoryNotFoundException")
        if not kw.get("nextToken"):
            return {"imageDetails": [{"imageDigest": "sha256:old", "imagePushedAt": "2020"}], "nextToken": "n"}
        return {"imageDetails": [{"imageDigest": self.mdigest, "imagePushedAt": "2024"}]}

    def batch_get_image(self, **kw):
        self._rec("batch_get_image")
        assert kw["imageIds"][0]["imageDigest"] == self.mdigest
        return {"images": [{"imageManifest": self.manifest}]}

    def get_download_url_for_layer(self, **kw):
        self._rec("get_download_url_for_layer")
        return {"downloadUrl": f"https://dl/{kw['layerDigest']}"}


def downloader_for(ecr):
    def dl(url, dest: Path, max_bytes):
        dest.write_bytes(ecr.urls[url])
    return dl


def test_ecr_scans_latest_image_with_digests_and_read_only():
    ecr = FakeEcr([tar_bytes([("var/lib/dpkg/status", DPKG)])])
    sc = AwsScanner("ecr", client_factory=Factory(ecr=ecr), downloader=downloader_for(ecr))
    out = sc.scan(Target(id="t", kind="ecr", params={"repository": "app"}), make_ctx(["us-east-1"]))
    assert out.status == "scanned", out.reason
    item = next(i for i in out.items if i.name == "bash")
    assert item.image_digest == ecr.mdigest and item.layer_digest == ecr.digests[0]
    assert ecr.calls.count("describe_images") == 2
    assert_read_only(ecr)


def test_ecr_layer_digest_mismatch_fails():
    ecr = FakeEcr([tar_bytes([("var/lib/dpkg/status", DPKG)])])
    ecr.urls = {u: b"tampered" for u in ecr.urls}
    sc = AwsScanner("ecr", client_factory=Factory(ecr=ecr), downloader=downloader_for(ecr))
    out = sc.scan(Target(id="t", kind="ecr", params={"repository": "app"}), make_ctx())
    assert out.status == "failed" and "mismatch" in out.reason


def test_ecr_access_denied_and_missing_repo():
    sc = AwsScanner("ecr", client_factory=Factory(ecr=FakeEcr([], deny=True)))
    out = sc.scan(Target(id="t", kind="ecr", params={"repository": "app"}), make_ctx(["us-east-1"]))
    assert out.status == "failed" and "ecr:DescribeImages" in out.reason and "app" in out.reason
    sc2 = AwsScanner("ecr", client_factory=Factory(ecr=FakeEcr([], repo_missing=True)))
    assert sc2.scan(Target(id="t", kind="ecr", params={"repository": "app"}), make_ctx()).status == "failed"
    assert sc2.scan(Target(id="t", kind="ecr"), make_ctx()).status == "failed"


# --- Lambda ---------------------------------------------------------------

def zip_bytes(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for n, c in files.items():
            zf.writestr(n, c)
    return buf.getvalue()


class FakeLambda(Fake):
    def __init__(self, functions, details, deny=None):
        super().__init__()
        self.functions, self.details, self.deny = functions, details, deny

    def list_functions(self, **kw):
        self._rec("list_functions")
        if self.deny:
            raise FakeClientError("AccessDeniedException")
        if not kw.get("Marker"):
            return {"Functions": self.functions[:1], "NextMarker": "m"}
        return {"Functions": self.functions[1:]}

    def get_function(self, FunctionName):
        self._rec("get_function")
        d = self.details[FunctionName]
        if isinstance(d, Exception):
            raise d
        return {"Code": d}


def test_lambda_runtime_zip_and_isolation():
    pkg = zip_bytes({
        "requirements.txt": "requests==2.0.0\n",
        "node_modules/left-pad/package.json": json.dumps({"name": "left-pad", "version": "1.3.0"}),
        "idna-3.4.dist-info/METADATA": "Metadata-Version: 2.1\nName: idna\nVersion: 3.4\n\nbody",
        "../evil/requirements.txt": "x==1\n",
    })
    funcs = [{"FunctionName": "a", "Runtime": "python3.9", "PackageType": "Zip"},
             {"FunctionName": "bad", "Runtime": "nodejs18.x", "PackageType": "Zip"},
             {"FunctionName": "c", "Runtime": "java17", "PackageType": "Zip"}]
    lam = FakeLambda(funcs, {"a": {"Location": "https://z/a"}, "bad": FakeClientError("AccessDeniedException"),
                             "c": {"Location": "https://z/c"}})
    urls = {"https://z/a": pkg, "https://z/c": zip_bytes({})}

    def dl(url, dest, mx):
        dest.write_bytes(urls[url])

    sc = AwsScanner("lambda", client_factory=Factory(**{"lambda": lam}), downloader=dl)
    out = sc.scan(Target(id="t", kind="lambda"), make_ctx(["us-east-1"]))
    assert out.status == "scanned"
    by = {(i.name, i.ecosystem): i for i in out.items}
    assert by[("python3.9", "lambda-runtime")].version == "3.9"
    assert ("java17", "lambda-runtime") in by and by[("java17", "lambda-runtime")].version == "17"
    assert ("requests", "pypi") in by and ("left-pad", "npm") in by and ("idna", "pypi") in by
    assert not any("evil" in i.location for i in out.items)
    assert any("unsafe archive entry" in w for w in out.warnings)
    # the denied function is isolated: warning names the action and function
    assert any("lambda:GetFunction" in w and "bad" in w for w in out.warnings)
    assert lam.calls.count("list_functions") == 2
    assert_read_only(lam)


def test_lambda_list_denied_fails_but_other_region_survives():
    denied = FakeLambda([], {}, deny=True)
    ok = FakeLambda([{"FunctionName": "f", "Runtime": "python3.12", "PackageType": "Zip"}],
                    {"f": {"Location": "https://z/f"}})

    class F:
        def __call__(self, service, region):
            return denied if region == "us-east-1" else ok

    sc = AwsScanner("lambda", client_factory=F(), downloader=lambda u, d, m: d.write_bytes(zip_bytes({})))
    out = sc.scan(Target(id="t", kind="lambda"), make_ctx(["us-east-1", "us-west-2"]))
    assert out.status == "scanned" and any("lambda:ListFunctions" in w for w in out.warnings)
    assert [i.name for i in out.items] == ["python3.12"]

    only_denied = AwsScanner("lambda", client_factory=lambda s, r: denied)
    res = only_denied.scan(Target(id="t", kind="lambda"), make_ctx(["us-east-1"]))
    assert res.status == "failed" and "lambda:ListFunctions" in res.reason


def test_lambda_container_image_carries_digest_via_ecr():
    layer = tar_bytes([("var/lib/dpkg/status", DPKG)])
    ecr = FakeEcr([layer])
    uri = f"123456789012.dkr.ecr.us-east-1.amazonaws.com/app@{ecr.mdigest}"
    lam = FakeLambda([{"FunctionName": "img", "PackageType": "Image"}],
                     {"img": {"ImageUri": "x", "ResolvedImageUri": uri}})
    sc = AwsScanner("lambda", client_factory=Factory(**{"lambda": lam, "ecr": ecr}),
                    downloader=downloader_for(ecr))
    out = sc.scan(Target(id="t", kind="lambda", params={"function": "img"}), make_ctx(["us-east-1"]))
    assert out.status == "scanned"
    bash = next(i for i in out.items if i.name == "bash")
    assert bash.image_digest == ecr.mdigest and bash.location.startswith("lambda:us-east-1:img")


def test_lambda_non_ecr_image_records_digest_only():
    d = "sha256:" + "a" * 64
    lam = FakeLambda([{"FunctionName": "img", "PackageType": "Image"}],
                     {"img": {"ImageUri": f"example.com/x@{d}"}})
    sc = AwsScanner("lambda", client_factory=Factory(**{"lambda": lam}))
    out = sc.scan(Target(id="t", kind="lambda"), make_ctx())
    assert out.items[0].image_digest == d and out.warnings


def test_aws_scanners_cover_all_kinds():
    assert sorted(s.kind for s in aws_scanners(client_factory=lambda s, r: None)) == ["aws-ec2", "ecr", "lambda"]
