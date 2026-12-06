"""AzureScanner: Azure VMs via Run Command and ACR images (Requirements 12.1, 12.2, 12.5, 12.6).

* Target kind ``azure-vm``: ``params['subscription']`` (else ``cloud.azure_subscriptions``),
  optional ``resource_group`` and ``vm``. Without ``vm`` every VM of the resource group
  (or subscription) is scanned; listing is paginated by the SDK iterators.
* Target kind ``acr``: ``params['registry']`` (login server or bare name), optional
  ``repository``. Manifest digests are enumerated and each image is pulled and walked
  layer by layer; items carry the manifest digest as ``image_digest``.

Credentials come only from ``DefaultAzureCredential`` (environment, managed identity,
CLI login); no credential is accepted as a target parameter. All calls are read-only
(VM ``begin_run_command`` runs fixed, read-only inventory queries). SDK clients are
created through injectable factories so tests run offline. A failure on one VM, image
or repository is reported as a warning and does not abort the others.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Sequence
from typing import Any, Protocol

from cve_sentinel.errors import lazy_import
from cve_sentinel.model.inventory import InventoryItem, Target
from cve_sentinel.scan.scanner import ScanContext, ScanOutcome
from cve_sentinel.scanners.hostinv import (
    WINDOWS_UNINSTALL_PS,
    CommandResult,
    collect_linux_inventory,
    parse_windows_uninstall,
    quote_argv,
)
from cve_sentinel.scanners.registry_common import (
    RegistryFetcher,
    describe_failure,
    finalize,
    scan_images,
    skopeo_fetcher,
)
from cve_sentinel.scanners.remote import reject_inline_secrets

_RC_MARK = "__CVES_RC="
_RG_RE = re.compile(r"/resourceGroups/([^/]+)/", re.IGNORECASE)


class AcrClient(Protocol):
    def list_repository_names(self) -> Iterable[str]: ...
    def list_manifest_digests(self, repository: str) -> Iterable[str]: ...


#: ``subscription_id -> ComputeManagementClient``-like object.
ComputeClientFactory = Callable[[str], Any]
#: ``login_server -> AcrClient``.
AcrClientFactory = Callable[[str], AcrClient]


def default_compute_factory(subscription_id: str) -> Any:
    identity = lazy_import("azure.identity", "azure")
    compute = lazy_import("azure.mgmt.compute", "azure")
    return compute.ComputeManagementClient(identity.DefaultAzureCredential(), subscription_id)


class _SdkAcrClient:
    def __init__(self, client: Any) -> None:
        self._c = client

    def list_repository_names(self) -> Iterable[str]:
        return self._c.list_repository_names()

    def list_manifest_digests(self, repository: str) -> Iterable[str]:
        return (p.digest for p in self._c.list_manifest_properties(repository))


def default_acr_factory(login_server: str) -> AcrClient:
    identity = lazy_import("azure.identity", "azure")
    acr = lazy_import("azure.containerregistry", "azure")
    client = acr.ContainerRegistryClient(f"https://{login_server}", identity.DefaultAzureCredential())
    return _SdkAcrClient(client)


def _os_name(vm: Any) -> str | None:
    os_type = getattr(getattr(getattr(vm, "storage_profile", None), "os_disk", None), "os_type", None)
    if os_type is None:
        return None
    return str(getattr(os_type, "value", os_type)).lower()


def _run_command_output(result: Any) -> tuple[str, str]:
    """Extract (stdout, stderr) from a Run Command result."""
    stdout = stderr = ""
    for status in getattr(result, "value", None) or []:
        code = str(getattr(status, "code", "") or "")
        message = str(getattr(status, "message", "") or "")
        if "StdErr" in code:
            stderr += message
        elif "StdOut" in code:
            stdout += message
    # Linux agent wraps both streams into the StdOut message.
    if "[stdout]" in stdout:
        _, _, rest = stdout.partition("[stdout]")
        out, _, err = rest.partition("[stderr]")
        return out.strip("\n"), (stderr + err).strip("\n")
    return stdout, stderr


class _VmRunner:
    """Executes fixed, read-only scripts on one VM through Run Command."""

    def __init__(self, client: Any, resource_group: str, name: str, windows: bool) -> None:
        self._c, self._rg, self._name, self._windows = client, resource_group, name, windows

    def script(self, lines: list[str]) -> str:
        poller = self._c.virtual_machines.begin_run_command(
            self._rg, self._name,
            {"command_id": "RunPowerShellScript" if self._windows else "RunShellScript", "script": lines},
        )
        out, _ = _run_command_output(poller.result())
        return out

    def argv(self, argv: Sequence[str]) -> CommandResult:
        poller = self._c.virtual_machines.begin_run_command(
            self._rg, self._name,
            {"command_id": "RunShellScript", "script": [f"{quote_argv(argv)}; echo {_RC_MARK}$?"]},
        )
        out, err = _run_command_output(poller.result())
        rc = 0
        lines = out.splitlines()
        if lines and lines[-1].startswith(_RC_MARK):
            rc = int(lines[-1][len(_RC_MARK):] or 0)
            out = "\n".join(lines[:-1])
        return CommandResult(out, err, rc)


class AzureScanner:
    """Handles target kinds ``azure-vm`` and ``acr`` (see module docstring)."""

    kind = "azure-vm"
    kinds = ("azure-vm", "acr")

    def __init__(
        self,
        compute_factory: ComputeClientFactory | None = None,
        acr_factory: AcrClientFactory | None = None,
        image_fetcher: RegistryFetcher | None = None,
    ) -> None:
        self._compute_factory = compute_factory or default_compute_factory
        self._acr_factory = acr_factory or default_acr_factory
        self._fetcher = image_fetcher or skopeo_fetcher()

    def registrations(self) -> dict[str, AzureScanner]:
        """``kind -> scanner`` mapping for engines that index scanners by kind."""
        return {k: self for k in self.kinds}

    def scan(self, target: Target, ctx: ScanContext) -> ScanOutcome:
        reject_inline_secrets(target.params)
        if target.kind == "acr":
            return self._scan_acr(target, ctx)
        if target.kind == "azure-vm":
            return self._scan_vms(target, ctx)
        return ScanOutcome(status="failed", reason=f"unsupported target kind {target.kind!r}")

    # -- VMs ---------------------------------------------------------------

    def _scan_vms(self, target: Target, ctx: ScanContext) -> ScanOutcome:
        p = target.params
        subs = [p["subscription"]] if p.get("subscription") else list(ctx.config.cloud.azure_subscriptions)
        if not subs:
            return ScanOutcome(status="failed", reason="missing 'subscription' parameter or cloud.azure_subscriptions")
        if p.get("vm") and not p.get("resource_group"):
            return ScanOutcome(status="failed", reason="'vm' requires 'resource_group'")
        items: list[InventoryItem] = []
        warnings: list[str] = []
        errors: list[str] = []
        ok = 0
        globs = ctx.fingerprints("shared_lib")
        for sub in subs:
            try:
                client = self._compute_factory(sub)
                vms = self._list_vms(client, p)
            except Exception as exc:  # noqa: BLE001
                if _is_missing_extra(exc):
                    raise
                errors.append(describe_failure(exc, "Microsoft.Compute/virtualMachines/read", f"{target.id} (subscription {sub})"))
                continue
            try:
                for vm in vms:
                    name = str(getattr(vm, "name", "") or "")
                    rg = p.get("resource_group") or _rg_of(vm)
                    label = f"azure-vm {sub}/{rg}/{name}"
                    try:
                        found = self._scan_vm(client, rg, name, vm, globs, warnings)
                        items.extend(found)
                        ok += 1
                    except Exception as exc:  # noqa: BLE001 - isolate per VM
                        errors.append(describe_failure(exc, "Microsoft.Compute/virtualMachines/runCommand/action", label))
            except Exception as exc:  # noqa: BLE001 - pagination failure
                if _is_missing_extra(exc):
                    raise
                errors.append(describe_failure(exc, "Microsoft.Compute/virtualMachines/read", f"{target.id} (subscription {sub})"))
        return finalize(items, warnings, ok, errors, f"no virtual machines found for {target.id}")

    @staticmethod
    def _list_vms(client: Any, p: dict[str, str]) -> Iterable[Any]:
        rg, vm = p.get("resource_group"), p.get("vm")
        if vm and rg:
            return [client.virtual_machines.get(rg, vm, expand="instanceView")]
        if rg:
            return client.virtual_machines.list(rg)
        return client.virtual_machines.list_all()

    def _scan_vm(self, client: Any, rg: str, name: str, vm: Any, globs: list[str],
                 warnings: list[str]) -> list[InventoryItem]:
        os_name = _os_name(vm)
        windows = os_name == "windows"
        runner = _VmRunner(client, rg, name, windows)
        if windows:
            items = parse_windows_uninstall(runner.script([WINDOWS_UNINSTALL_PS]))
            vm_warnings: list[str] = []
        else:
            items, vm_warnings = collect_linux_inventory(runner.argv, globs)
        warnings.extend(f"{name}: {w}" for w in vm_warnings)
        return [i.model_copy(update={"location": f"{name}:{i.location}"}) for i in items]

    # -- ACR ---------------------------------------------------------------

    def _scan_acr(self, target: Target, ctx: ScanContext) -> ScanOutcome:
        registry = target.params.get("registry")
        if not registry:
            return ScanOutcome(status="failed", reason="missing 'registry' parameter")
        login = registry if "." in registry else f"{registry}.azurecr.io"
        try:
            client = self._acr_factory(login)
        except Exception as exc:  # noqa: BLE001
            if _is_missing_extra(exc):
                raise
            return ScanOutcome(status="failed", reason=describe_failure(exc, "acr/pull", target.id))
        repo_filter = target.params.get("repository")

        errors: list[str] = []

        def refs() -> Iterable[tuple[str, str]]:
            repos = [repo_filter] if repo_filter else client.list_repository_names()
            for repo in repos:
                try:
                    digests = list(client.list_manifest_digests(repo))
                except Exception as exc:  # noqa: BLE001 - isolate per repository
                    if _is_missing_extra(exc):
                        raise
                    errors.append(describe_failure(exc, "Microsoft.ContainerRegistry/registries/manifests/read",
                                                   f"{login}/{repo}"))
                    continue
                for digest in digests:
                    yield f"{login}/{repo}@{digest}", digest

        outcome = scan_images(refs(), target=target, ctx=ctx, fetcher=self._fetcher,
                              operation="Microsoft.ContainerRegistry/registries/repositories/read")
        outcome.warnings.extend(errors)
        if outcome.status == "scanned" and errors and any(w.startswith("no images found") for w in outcome.warnings):
            return ScanOutcome(status="failed", reason=errors[0], warnings=outcome.warnings)
        return outcome


def _rg_of(vm: Any) -> str:
    m = _RG_RE.search(str(getattr(vm, "id", "") or ""))
    return m.group(1) if m else ""


def _is_missing_extra(exc: BaseException) -> bool:
    from cve_sentinel.errors import MissingExtraError

    return isinstance(exc, MissingExtraError)
