"""Property test: per-digest image scanning fans out to all users (Req 13.3)."""
from __future__ import annotations

from collections import defaultdict
from types import SimpleNamespace as NS

from hypothesis import given, settings
from hypothesis import strategies as st

from cve_sentinel.config.model import ConfigModel
from cve_sentinel.model.inventory import InventoryItem, Target
from cve_sentinel.scan.scanner import ScanContext, ScanOutcome
from cve_sentinel.scanners.k8s import K8sScanner
from cve_sentinel.versioning.ast import AffectedAST

DIGESTS = ["sha256:" + c * 64 for c in "abcdef"]
REPOS = ["reg/app", "reg/db", "other/web", "reg/side"]
TAGS = ["1", "2", "latest"]


def _ctx() -> ScanContext:
    return ScanContext(ast=AffectedAST(cve_id="CVE-2020-0001", nodes=[]), config=ConfigModel())


class _Api:
    def __init__(self, pods):
        self.pods = pods

    def list_pod_for_all_namespaces(self, **kw):
        return NS(items=self.pods, metadata=NS(_continue=None))

    def list_namespaced_pod(self, namespace, **kw):
        return NS(items=[p for p in self.pods if p.metadata.namespace == namespace],
                  metadata=NS(_continue=None))


class _ImageScanner:
    """Records scans; returns per-digest findings, including duplicates."""

    def __init__(self):
        self.refs: list[str] = []

    def scan(self, target, ctx):
        ref = target.params["ref"]
        self.refs.append(ref)
        digest = ref.split("@", 1)[1]
        # The real ImageScanner records the image digest on each item (Req 10.4).
        mk = lambda n: InventoryItem(name=n, version="1.0", location=f"/pkg/{n}",  # noqa: E731
                                     image_digest=digest)
        return ScanOutcome(status="scanned", items=[mk(f"pkg-{digest[7:9]}"), mk(f"pkg-{digest[7:9]}"),
                                                    mk("common")])


# A pod is a list of containers; each container uses (repo, tag, digest) from small pools so
# digests collide across containers and pods.
_container = st.tuples(st.sampled_from(REPOS), st.sampled_from(TAGS), st.sampled_from(DIGESTS))
_pods = st.lists(
    st.tuples(st.sampled_from(["ns1", "ns2", "ns3"]), st.lists(_container, min_size=1, max_size=4)),
    min_size=1, max_size=6,
)


def _build(spec):
    pods, users = [], defaultdict(set)
    for i, (ns, containers) in enumerate(spec):
        name = f"pod{i}"
        cspecs, statuses = [], []
        for j, (repo, tag, digest) in enumerate(containers):
            cname = f"c{j}"
            cspecs.append(NS(name=cname, image=f"{repo}:{tag}"))
            statuses.append(NS(name=cname, image=f"{repo}:{tag}", image_id=f"docker-pullable://{repo}@{digest}"))
            users[digest].add((ns, name, cname))
        pods.append(NS(
            metadata=NS(namespace=ns, name=name),
            spec=NS(containers=cspecs, init_containers=None, ephemeral_containers=None),
            status=NS(container_statuses=statuses, init_container_statuses=None,
                      ephemeral_container_statuses=None),
        ))
    return pods, users


# Feature: cve-sentinel, Property 21: Per-digest image scanning fans out to all users
# **Validates: Requirements 13.3**
@settings(max_examples=100, deadline=None)
@given(_pods)
def test_each_digest_scanned_once_and_fanned_out_to_all_users(spec):
    pods, users = _build(spec)
    img = _ImageScanner()
    out = K8sScanner(lambda c: _Api(pods), img).scan(Target(id="t", kind="k8s", params={}), _ctx())

    assert out.status == "scanned"
    # Each unique digest scanned exactly once.
    scanned_digests = [r.split("@", 1)[1] for r in img.refs]
    assert sorted(scanned_digests) == sorted(users)

    # Findings fan out to every (namespace, pod, container) using the digest, and only to those.
    seen: dict[str, set] = defaultdict(set)
    per_ref_counts: dict[tuple, int] = defaultdict(int)
    for it in out.items:
        ref = (it.k8s.namespace, it.k8s.pod, it.k8s.container)
        seen[it.image_digest].add(ref)
        per_ref_counts[(it.image_digest, ref, it.name)] += 1
    assert dict(seen) == dict(users)
    # Duplicate findings from the image scan are collapsed once per user.
    assert all(c == 1 for c in per_ref_counts.values())
