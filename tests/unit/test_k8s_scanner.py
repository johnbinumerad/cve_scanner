"""Offline tests for K8sScanner with fake clients (Req 13.1-13.6)."""
from __future__ import annotations

from types import SimpleNamespace as NS

import pytest

from cve_sentinel.config.model import ConfigModel
from cve_sentinel.errors import MissingExtraError
from cve_sentinel.model.inventory import InventoryItem, Target
from cve_sentinel.scan.scanner import ScanContext, ScanOutcome
from cve_sentinel.scanners.k8s import K8sScanner, extract_digest, is_proxy_image
from cve_sentinel.versioning.ast import AffectedAST

D1 = "sha256:" + "a" * 64
D2 = "sha256:" + "b" * 64


def ctx() -> ScanContext:
    return ScanContext(ast=AffectedAST(cve_id="CVE-2020-0001", nodes=[]), config=ConfigModel())


def pod(ns, name, containers, init=(), ids=None):
    ids = ids or {}
    mk = lambda lst: [NS(name=n, image=i) for n, i in lst]  # noqa: E731
    st = lambda lst: [NS(name=n, image=i, image_id=ids.get(n)) for n, i in lst]  # noqa: E731
    return NS(
        metadata=NS(namespace=ns, name=name),
        spec=NS(containers=mk(containers), init_containers=mk(init), ephemeral_containers=None),
        status=NS(container_statuses=st(containers), init_container_statuses=st(init),
                  ephemeral_container_statuses=None),
    )


class FakeApi:
    def __init__(self, pods, deny=()):
        self.pods, self.deny, self.calls = pods, set(deny), []

    def _resp(self, pods):
        return NS(items=pods, metadata=NS(_continue=None))

    def list_pod_for_all_namespaces(self, **kw):
        self.calls.append(("list_pod_for_all_namespaces", None))
        if None in self.deny:
            raise NS_Exc(403)
        return self._resp(self.pods)

    def list_namespaced_pod(self, namespace, **kw):
        self.calls.append(("list_namespaced_pod", namespace))
        if namespace in self.deny:
            raise NS_Exc(403)
        return self._resp([p for p in self.pods if p.metadata.namespace == namespace])


class NS_Exc(Exception):
    def __init__(self, status):
        super().__init__("denied")
        self.status = status


class FakeImageScanner:
    def __init__(self, fail=()):
        self.targets, self.fail = [], set(fail)

    def scan(self, target, ctx):
        self.targets.append(target)
        if any(f in target.params["ref"] for f in self.fail):
            return ScanOutcome(status="failed", reason="boom")
        return ScanOutcome(status="scanned", items=[
            InventoryItem(name="openssl", version="1.0", location="/var/lib/dpkg/status"),
            InventoryItem(name="openssl", version="1.0", location="/var/lib/dpkg/status"),
        ])


def run(api, scanner, **params):
    return K8sScanner(lambda c: api, scanner).scan(Target(id="c", kind="k8s", params=params), ctx())


def test_digest_scanned_once_and_fanned_out_to_all_users():
    pods = [
        pod("a", "p1", [("app", "r/x:1")], ids={"app": f"docker-pullable://r/x@{D1}"}),
        pod("b", "p2", [("app", "r/x:1"), ("side", "r/y:2")], init=[("init", "r/x:1")],
            ids={"app": f"r/x@{D1}", "init": f"r/x@{D1}", "side": f"r/y@{D2}"}),
    ]
    img = FakeImageScanner()
    out = run(FakeApi(pods), img)
    assert out.status == "scanned"
    assert len(img.targets) == 2  # one scan per unique digest
    refs = {(i.k8s.namespace, i.k8s.pod, i.k8s.container, i.image_digest) for i in out.items}
    assert refs == {("a", "p1", "app", D1), ("b", "p2", "app", D1), ("b", "p2", "init", D1),
                    ("b", "p2", "side", D2)}
    assert all(i.k8s is not None for i in out.items)


def test_namespace_filter_and_all_namespaces_and_read_only_calls():
    pods = [pod("a", "p1", [("c", "i:1")], ids={"c": f"i@{D1}"}),
            pod("b", "p2", [("c", "i:1")], ids={"c": f"i@{D1}"})]
    api = FakeApi(pods)
    out = run(api, FakeImageScanner(), namespaces="a")
    assert {i.k8s.namespace for i in out.items} == {"a"}
    assert api.calls == [("list_namespaced_pod", "a")]
    api2 = FakeApi(pods)
    run(api2, FakeImageScanner())
    assert api2.calls == [("list_pod_for_all_namespaces", None)]
    assert all(c[0].startswith("list_") for c in api.calls + api2.calls)


def test_forbidden_reports_resource_and_verb():
    out = run(FakeApi([], deny={None}), FakeImageScanner())
    assert out.status == "failed"
    assert "list" in out.reason and "pods" in out.reason


def test_partial_namespace_denial_warns():
    pods = [pod("a", "p1", [("c", "i:1")], ids={"c": f"i@{D1}"})]
    out = run(FakeApi(pods, deny={"b"}), FakeImageScanner(), namespaces="a,b")
    assert out.status == "scanned" and any("'pods' in namespace b" in w for w in out.warnings)


def test_image_failure_is_warning_unless_all_fail():
    pods = [pod("a", "p1", [("c", "r/x:1"), ("d", "r/y:1")], ids={"c": f"r/x@{D1}", "d": f"r/y@{D2}"})]
    out = run(FakeApi(pods), FakeImageScanner(fail={"r/y"}))
    assert out.status == "scanned" and any("boom" in w for w in out.warnings)
    out = run(FakeApi(pods), FakeImageScanner(fail={"r/"}))
    assert out.status == "failed"


def test_no_digest_falls_back_to_ref_and_proxy_flagged():
    pods = [pod("a", "p1", [("c", "docker.io/istio/proxyv2:1.20")])]
    img = FakeImageScanner()
    out = run(FakeApi(pods), img)
    assert img.targets[0].params["ref"] == "docker.io/istio/proxyv2:1.20"
    assert img.targets[0].params["proxy"] == "istio"
    assert out.items[0].image_digest is None


def test_helpers():
    assert extract_digest(f"docker-pullable://r/x@{D1}", "r/x:1") == D1
    assert extract_digest(None, "r/x:1") is None
    assert is_proxy_image("envoyproxy/envoy:v1.28") == "envoy"
    assert is_proxy_image("nginx:1") is None


def test_inline_secret_rejected():
    out = run(FakeApi([]), FakeImageScanner(), token="x")
    assert out.status == "failed"


def test_missing_kubernetes_extra(monkeypatch):
    import importlib

    def boom(name, *a, **k):
        raise ModuleNotFoundError("no", name="kubernetes")

    monkeypatch.setattr(importlib, "import_module", boom)
    with pytest.raises(MissingExtraError) as e:
        K8sScanner(image_scanner=FakeImageScanner()).scan(Target(id="c", kind="k8s"), ctx())
    assert "cve-sentinel[k8s]" in str(e.value)


def test_namespaces_accept_comma_and_semicolon_separators():
    pods = [pod(n, f"p-{n}", [("c", "i:1")], ids={"c": f"i@{D1}"}) for n in "abc"]
    for sep in (",", ";", "; "):
        api = FakeApi(pods)
        out = run(api, FakeImageScanner(), namespaces=f"a{sep}b")
        assert api.calls == [("list_namespaced_pod", "a"), ("list_namespaced_pod", "b")]
        assert {i.k8s.namespace for i in out.items} == {"a", "b"}
