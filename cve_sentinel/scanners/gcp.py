"""GcpScanner: Compute Engine via OS Config inventory and Artifact Registry images (Requirements 12.3-12.6).

* Target kind ``gcp-gce``: ``params['project']`` (else ``cloud.gcp_projects``), ``zone`` and
  optional ``instance`` (name or numeric id). Without ``instance`` every instance inventory
  in the zone is listed (paginated by the SDK pager). Inventory comes from the OS Config
  service (guest agent report); no SSH session is opened.
* Target kind ``gcp-ar``: ``params['location']``, ``project`` (else ``cloud.gcp_projects``),
  optional ``repository``. Docker images are listed, pulled and walked layer by layer;
  items carry the manifest digest as ``image_digest``.

Credentials come only from Application Default Credentials; no credential is accepted as a
target parameter. All calls are read-only. SDK clients are created through injectable
factories so tests run offline. A failure on one instance, repository or image is reported
as a warning and does not abort the others.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any, Protocol

from cve_sentinel.errors import MissingExtraError, lazy_import
from cve_sentinel.model.inventory import InventoryItem, Target
from cve_sentinel.scan.scanner import ScanContext, ScanOutcome
from cve_sentinel.scanners.lockfiles import make_purl
from cve_sentinel.scanners.registry_common import (
    RegistryFetcher,
    describe_failure,
    finalize,
    scan_images,
    skopeo_fetcher,
)
from cve_sentinel.scanners.remote import reject_inline_secrets


class OsConfigClient(Protocol):
    def get_inventory(self, name: str) -> Any: ...
    def list_inventories(self, parent: str) -> Iterable[Any]: ...


class ArtifactRegistryClient(Protocol):
    def list_repositories(self, parent: str) -> Iterable[str]: ...
    def list_docker_image_uris(self, repository: str) -> Iterable[str]: ...


OsConfigClientFactory = Callable[[], OsConfigClient]
ArtifactRegistryClientFactory = Callable[[], ArtifactRegistryClient]


class _SdkOsConfig:
    def __init__(self, module: Any, client: Any) -> None:
        self._view = module.InventoryView.FULL
        self._c = client

    def get_inventory(self, name: str) -> Any:
        return self._c.get_inventory(request={"name": name, "view": self._view})

    def list_inventories(self, parent: str) -> Iterable[Any]:
        return self._c.list_inventories(request={"parent": parent, "view": self._view})


def default_osconfig_factory() -> OsConfigClient:
    module = lazy_import("google.cloud.osconfig_v1", "gcp")
    return _SdkOsConfig(module, module.OsConfigZonalServiceClient())


class _SdkArtifactRegistry:
    def __init__(self, client: Any) -> None:
        self._c = client

    def list_repositories(self, parent: str) -> Iterable[str]:
        return (r.name for r in self._c.list_repositories(parent=parent))

    def list_docker_image_uris(self, repository: str) -> Iterable[str]:
        return (i.uri for i in self._c.list_docker_images(parent=repository))


def default_artifact_registry_factory() -> ArtifactRegistryClient:
    module = lazy_import("google.cloud.artifactregistry_v1", "gcp")
    return _SdkArtifactRegistry(module.ArtifactRegistryClient())


#: installed_package oneof field -> (purl type, name attribute, version attribute)
_PACKAGE_FIELDS: tuple[tuple[str, str, str, str], ...] = (
    ("apt_package", "deb", "package_name", "version"),
    ("yum_package", "rpm", "package_name", "version"),
    ("zypper_package", "rpm", "package_name", "version"),
    ("cos_package", "generic", "package_name", "version"),
    ("gem_package", "gem", "package_name", "version"),
    ("python_package", "pypi", "package_name", "version"),
    ("windows_application", "windows", "display_name", "display_version"),
)


def inventory_items(inventory: Any, instance: str) -> list[InventoryItem]:
    """Convert an OS Config ``Inventory`` into inventory items."""
    items: list[InventoryItem] = []
    seen: set[tuple[str, str, str]] = set()
    for entry in (getattr(inventory, "items", None) or {}).values():
        pkg = getattr(entry, "installed_package", None)
        if pkg is None:
            continue
        for fld, ptype, name_attr, ver_attr in _PACKAGE_FIELDS:
            sub = getattr(pkg, fld, None)
            name = str(getattr(sub, name_attr, "") or "") if sub is not None else ""
            version = str(getattr(sub, ver_attr, "") or "") if sub is not None else ""
            if not name or not version or (ptype, name, version) in seen:
                continue
            seen.add((ptype, name, version))
            purl = None if ptype == "windows" else make_purl(ptype, name, version)
            items.append(InventoryItem(name=name, version=version, ecosystem=ptype, purl=purl,
                                       location=f"{instance}:os-config"))
    return items


class GcpScanner:
    """Handles target kinds ``gcp-gce`` and ``gcp-ar`` (see module docstring)."""

    kind = "gcp-gce"
    kinds = ("gcp-gce", "gcp-ar")

    def __init__(
        self,
        osconfig_factory: OsConfigClientFactory | None = None,
        artifact_registry_factory: ArtifactRegistryClientFactory | None = None,
        image_fetcher: RegistryFetcher | None = None,
    ) -> None:
        self._osconfig_factory = osconfig_factory or default_osconfig_factory
        self._ar_factory = artifact_registry_factory or default_artifact_registry_factory
        self._fetcher = image_fetcher or skopeo_fetcher()

    def registrations(self) -> dict[str, GcpScanner]:
        """``kind -> scanner`` mapping for engines that index scanners by kind."""
        return {k: self for k in self.kinds}

    def scan(self, target: Target, ctx: ScanContext) -> ScanOutcome:
        reject_inline_secrets(target.params)
        if target.kind not in self.kinds:
            return ScanOutcome(status="failed", reason=f"unsupported target kind {target.kind!r}")
        p = target.params
        projects = [p["project"]] if p.get("project") else list(ctx.config.cloud.gcp_projects)
        if not projects:
            return ScanOutcome(status="failed", reason="missing 'project' parameter or cloud.gcp_projects")
        if target.kind == "gcp-ar":
            return self._scan_ar(target, ctx, projects)
        return self._scan_gce(target, projects)

    # -- Compute Engine ------------------------------------------------------

    def _scan_gce(self, target: Target, projects: list[str]) -> ScanOutcome:
        p = target.params
        zone = p.get("zone")
        if not zone:
            return ScanOutcome(status="failed", reason="missing 'zone' parameter")
        client = self._osconfig_factory()
        items: list[InventoryItem] = []
        warnings: list[str] = []
        errors: list[str] = []
        ok = 0
        for project in projects:
            base = f"projects/{project}/locations/{zone}/instances"
            instance = p.get("instance")
            label = f"gcp-gce {project}/{zone}/{instance or '*'}"
            try:
                if instance:
                    inventories: Iterable[Any] = [client.get_inventory(f"{base}/{instance}/inventory")]
                else:
                    inventories = client.list_inventories(f"{base}/-")
                for inv in inventories:
                    inst = _instance_of(getattr(inv, "name", "") or "", instance)
                    try:
                        found = inventory_items(inv, inst)
                    except Exception as exc:  # noqa: BLE001 - isolate per instance
                        errors.append(describe_failure(exc, "parse inventory", f"gcp-gce {project}/{zone}/{inst}"))
                        continue
                    if not found:
                        warnings.append(f"{inst}: OS Config returned no installed packages "
                                        "(is the OS Config agent enabled?)")
                    items.extend(found)
                    ok += 1
            except MissingExtraError:
                raise
            except Exception as exc:  # noqa: BLE001 - isolate per project/instance
                errors.append(describe_failure(exc, "osconfig.inventories.get", label))
        return finalize(items, warnings, ok, errors, f"no instance inventories found for {target.id}")

    # -- Artifact Registry ---------------------------------------------------

    def _scan_ar(self, target: Target, ctx: ScanContext, projects: list[str]) -> ScanOutcome:
        p = target.params
        location = p.get("location")
        if not location:
            return ScanOutcome(status="failed", reason="missing 'location' parameter")
        client = self._ar_factory()
        errors: list[str] = []

        def refs() -> Iterable[tuple[str, str]]:
            for project in projects:
                parent = f"projects/{project}/locations/{location}"
                try:
                    repos = ([f"{parent}/repositories/{p['repository']}"] if p.get("repository")
                             else list(client.list_repositories(parent)))
                except MissingExtraError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    errors.append(describe_failure(exc, "artifactregistry.repositories.list", f"{target.id} ({parent})"))
                    continue
                for repo in repos:
                    try:
                        for uri in client.list_docker_image_uris(repo):
                            _, _, digest = uri.partition("@")
                            if digest:
                                yield uri, digest
                    except MissingExtraError:
                        raise
                    except Exception as exc:  # noqa: BLE001 - isolate per repository
                        errors.append(describe_failure(exc, "artifactregistry.dockerimages.list", repo))

        outcome = scan_images(refs(), target=target, ctx=ctx, fetcher=self._fetcher,
                              operation="artifactregistry.repositories.list")
        outcome.warnings.extend(errors)
        if outcome.status == "scanned" and errors and any(w.startswith("no images found") for w in outcome.warnings):
            # Nothing was scanned and listing failed: the target failed.
            return ScanOutcome(status="failed", reason=errors[0], warnings=outcome.warnings)
        return outcome


def _instance_of(inventory_name: str, fallback: str | None) -> str:
    parts = inventory_name.split("/")
    if "instances" in parts:
        i = parts.index("instances")
        if i + 1 < len(parts):
            return parts[i + 1]
    return fallback or "unknown"
