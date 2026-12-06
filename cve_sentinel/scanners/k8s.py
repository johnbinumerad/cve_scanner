"""K8sScanner: cluster-wide pod image inventory (Requirements 13.1-13.6).

Only read-only ``list`` calls on pods are issued, using the kubeconfig or
in-cluster service account (never inline credentials). Container, init
container and ephemeral container images are collected, each image is scanned
once per unique digest through an injectable image scanner, and the result is
fanned out to every pod/container that uses that digest.

Target params: ``context`` (kubeconfig context, optional) and ``namespaces``
(separated by ``,`` or ``;``, optional; default all namespaces).
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from cve_sentinel.errors import lazy_import
from cve_sentinel.model.inventory import InventoryItem, K8sRef, Target
from cve_sentinel.scan.matcher import dedupe_by_image_digest
from cve_sentinel.scan.scanner import ScanContext, ScanOutcome
from cve_sentinel.scanners.remote import RemoteScanError, reject_inline_secrets

_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
_PROXY_RE = re.compile(r"(^|/)(envoy[\w.-]*|proxyv2[\w.-]*|istio/proxy[\w.-]*)(:|@|$)", re.IGNORECASE)
PAGE_SIZE = 500


class PodLister(Protocol):
    """The slice of ``kubernetes.client.CoreV1Api`` that is used (read-only)."""

    def list_pod_for_all_namespaces(self, **kwargs: Any) -> Any: ...

    def list_namespaced_pod(self, namespace: str, **kwargs: Any) -> Any: ...


class ImageScannerLike(Protocol):
    def scan(self, target: Target, ctx: ScanContext) -> ScanOutcome: ...


ClientFactory = Callable[[str | None], PodLister]


def default_client_factory(context: str | None) -> PodLister:
    """Build a CoreV1Api from kubeconfig, falling back to in-cluster credentials."""
    k8s = lazy_import("kubernetes", "k8s")
    config = lazy_import("kubernetes.config", "k8s")
    client = lazy_import("kubernetes.client", "k8s")
    try:
        config.load_kube_config(context=context)
    except Exception:  # noqa: BLE001 - no kubeconfig; try the pod service account
        if context:
            raise
        config.load_incluster_config()
    del k8s
    return client.CoreV1Api()


@dataclass(frozen=True)
class PodImage:
    ref: K8sRef
    image: str
    digest: str | None


@dataclass
class _Group:
    image: str
    digest: str | None
    users: list[K8sRef] = field(default_factory=list)


def extract_digest(image_id: str | None, image: str) -> str | None:
    """Digest from a pod status ``imageID`` (preferred) or from a digest-pinned image ref."""
    for text in (image_id or "", image):
        m = _DIGEST_RE.search(text)
        if m:
            return m.group(0)
    return None


def is_proxy_image(image: str) -> str | None:
    """Return ``'envoy'`` / ``'istio'`` when the image looks like a service-mesh proxy."""
    if not _PROXY_RE.search(image):
        return None
    return "istio" if re.search(r"istio|proxyv2", image, re.IGNORECASE) else "envoy"


def _repo(image: str) -> str:
    base = image.split("@", 1)[0]
    last = base.rsplit("/", 1)[-1]
    if ":" in last:
        base = base[: len(base) - len(last)] + last.split(":", 1)[0]
    return base


def _scan_ref(image: str, image_id: str | None, digest: str | None) -> str:
    if not digest:
        return image
    return f"{_repo(image)}@{digest}"


def collect_pod_images(pod: Any) -> list[tuple[PodImage, str | None]]:
    """All container, init container and ephemeral container images of a pod."""
    meta, spec, status = pod.metadata, pod.spec, getattr(pod, "status", None)
    out: list[tuple[PodImage, str | None]] = []
    for specs_attr, status_attr in (
        ("containers", "container_statuses"),
        ("init_containers", "init_container_statuses"),
        ("ephemeral_containers", "ephemeral_container_statuses"),
    ):
        statuses = {s.name: s for s in (getattr(status, status_attr, None) or [])}
        for c in getattr(spec, specs_attr, None) or []:
            st = statuses.get(c.name)
            image_id = getattr(st, "image_id", None) if st else None
            image = c.image
            if st is not None and not image:
                image = getattr(st, "image", "") or ""
            out.append((
                PodImage(K8sRef(namespace=meta.namespace, pod=meta.name, container=c.name),
                         image, extract_digest(image_id, image)),
                image_id,
            ))
    return out


def _denied(exc: BaseException) -> bool:
    return getattr(exc, "status", None) == 403


class K8sScanner:
    """Target kind ``k8s``."""

    kind = "k8s"

    def __init__(
        self,
        client_factory: ClientFactory | None = None,
        image_scanner: ImageScannerLike | None = None,
    ) -> None:
        self._factory = client_factory or default_client_factory
        self._image_scanner = image_scanner

    # -- listing -----------------------------------------------------------------
    def _list(self, api: PodLister, namespace: str | None) -> list[Any]:
        pods: list[Any] = []
        token: str | None = None
        while True:
            kwargs: dict[str, Any] = {"limit": PAGE_SIZE}
            if token:
                kwargs["_continue"] = token
            resp = (api.list_pod_for_all_namespaces(**kwargs) if namespace is None
                    else api.list_namespaced_pod(namespace, **kwargs))
            pods.extend(resp.items or [])
            token = getattr(getattr(resp, "metadata", None), "_continue", None)
            if not token:
                return pods

    def _image_scanner_or_default(self) -> ImageScannerLike:
        if self._image_scanner is None:
            from cve_sentinel.scanners.image import ImageScanner

            self._image_scanner = ImageScanner()
        return self._image_scanner

    # -- scan --------------------------------------------------------------------
    def scan(self, target: Target, ctx: ScanContext) -> ScanOutcome:
        try:
            reject_inline_secrets(target.params)
            namespaces = [n.strip() for n in re.split(r"[,;]", target.params.get("namespaces", "")) if n.strip()]
            api = self._factory(target.params.get("context") or None)
        except RemoteScanError as exc:
            return ScanOutcome(status="failed", reason=str(exc))
        # MissingExtraError (a SentinelError, not RemoteScanError) propagates to the engine.
        except Exception as exc:  # noqa: BLE001
            from cve_sentinel.errors import SentinelError

            if isinstance(exc, SentinelError):
                raise
            return ScanOutcome(status="failed", reason=f"cannot load Kubernetes credentials: {type(exc).__name__}")

        warnings: list[str] = []
        pods: list[Any] = []
        denied: list[str] = []
        for ns in namespaces or [None]:
            scope = f"namespace {ns}" if ns else "all namespaces"
            try:
                pods.extend(self._list(api, ns))
            except Exception as exc:  # noqa: BLE001
                if _denied(exc):
                    denied.append(f"authorization denied: verb 'list' on resource 'pods' in {scope}")
                else:
                    denied_reason = f"cannot list pods in {scope}: {type(exc).__name__}"
                    warnings.append(denied_reason)
                    denied.append(denied_reason)
        if denied and len(denied) == len(namespaces or [None]):
            return ScanOutcome(status="failed", reason="; ".join(denied), warnings=warnings)
        warnings.extend(denied)

        groups: dict[str, _Group] = {}
        proxies: dict[str, str] = {}
        for pod in pods:
            for pi, image_id in collect_pod_images(pod):
                if not pi.image and not pi.digest:
                    continue
                key = pi.digest or f"ref:{pi.image}"
                g = groups.setdefault(key, _Group(image=_scan_ref(pi.image, image_id, pi.digest), digest=pi.digest))
                g.users.append(pi.ref)
                proxy = is_proxy_image(pi.image)
                if proxy:
                    proxies[key] = proxy

        items: list[InventoryItem] = []
        failures = 0
        scanner = self._image_scanner_or_default() if groups else None
        for key, g in groups.items():
            params = {"ref": g.image, "source": "registry"}
            if key in proxies:
                params["proxy"] = proxies[key]
            sub = Target(id=f"{target.id}:{g.image}", kind="image", params=params)
            try:
                assert scanner is not None
                out = scanner.scan(sub, ctx)
            except Exception as exc:  # noqa: BLE001
                out = ScanOutcome(status="failed", reason=f"{type(exc).__name__}")
            warnings.extend(out.warnings)
            if out.status != "scanned":
                failures += 1
                warnings.append(f"image {g.image} {out.status}: {out.reason}")
                continue
            unique = dedupe_by_image_digest(out.items)  # once per digest ...
            for ref in g.users:  # ... then fan out to every pod/container using it
                for it in unique:
                    items.append(it.model_copy(update={
                        "k8s": ref,
                        "image_digest": it.image_digest or g.digest,
                    }))
        if groups and failures == len(groups):
            return ScanOutcome(status="failed", reason="all image scans failed", warnings=warnings)
        return ScanOutcome(status="scanned", items=items, warnings=warnings)


__all__ = ["K8sScanner", "default_client_factory", "collect_pod_images", "extract_digest", "is_proxy_image"]
