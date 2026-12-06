"""Helpers shared by the Azure and GCP scanners (Requirements 12.2, 12.4, 12.6).

Everything here is read-only: registries are only listed and images are pulled
(never run), and authorization failures are turned into a human-readable
"denied operation + target" message.
"""
from __future__ import annotations

import tempfile
from collections.abc import Callable, Iterable
from pathlib import Path

from cve_sentinel.model.inventory import InventoryItem, Target
from cve_sentinel.scan.scanner import ScanContext, ScanOutcome
from cve_sentinel.scanners.hostinv import CommandRunner, subprocess_runner
from cve_sentinel.scanners.image import ImageScanner, RpmReader
from cve_sentinel.scanners.remote import ConnectionFailed

#: ``(image_ref, dest_dir) -> path`` of an OCI layout / image tarball. Injectable.
RegistryFetcher = Callable[[str, Path], Path]

_DENIED_NAMES = frozenset({
    "PermissionDenied", "Forbidden", "ClientAuthenticationError", "AuthorizationFailed",
    "Unauthenticated", "Unauthorized",
})


def is_denied(exc: BaseException) -> bool:
    """True when ``exc`` looks like an authorization failure from an Azure/GCP SDK."""
    if any(c.__name__ in _DENIED_NAMES for c in type(exc).__mro__):
        return True
    for attr in ("status_code", "code"):
        value = getattr(exc, attr, None)
        if isinstance(value, int) and value in (401, 403):
            return True
    return str(getattr(exc, "error_code", "") or "") in ("AuthorizationFailed", "AuthorizationPermissionMismatch")


def denied_message(operation: str, target: str) -> str:
    return f"access denied: operation {operation} on {target}"


def describe_failure(exc: BaseException, operation: str, target: str) -> str:
    """Per-resource failure text; never includes SDK message bodies (may echo tokens)."""
    if is_denied(exc):
        return denied_message(operation, target)
    return f"{operation} failed on {target}: {type(exc).__name__}"


def finalize(items: list[InventoryItem], warnings: list[str], ok: int, errors: list[str],
             empty_message: str) -> ScanOutcome:
    """Fail only when every resource failed; partial failures become warnings."""
    warnings.extend(errors)
    if ok == 0 and errors:
        return ScanOutcome(status="failed", reason=errors[0], warnings=warnings)
    if ok == 0:
        warnings.append(empty_message)
    return ScanOutcome(status="scanned", items=items, warnings=warnings)


def skopeo_fetcher(runner: CommandRunner | None = None) -> RegistryFetcher:
    """Pull an image into an OCI layout with ``skopeo copy`` (nothing is started).

    Registry auth comes from the ambient container credential store
    (``az acr login`` / ``gcloud auth configure-docker``), never from parameters.
    """
    run = runner or subprocess_runner(timeout_s=900.0)

    def fetch(ref: str, dest: Path) -> Path:
        out = dest / "oci"
        res = run(["skopeo", "copy", "--override-os", "linux", f"docker://{ref}", f"oci:{out}:image"])
        if res.returncode == 127:
            raise ConnectionFailed("skopeo is required to pull registry images but was not found")
        if res.returncode != 0:
            raise ConnectionFailed(f"cannot pull {ref}: {res.stderr.strip()[:200] or res.returncode}")
        return out

    return fetch


def scan_images(
    refs: Iterable[tuple[str, str]],
    *,
    target: Target,
    ctx: ScanContext,
    fetcher: RegistryFetcher,
    operation: str,
    rpm_reader: RpmReader | None = None,
) -> ScanOutcome:
    """Scan ``(ref, manifest_digest)`` pairs; failures are isolated per image.

    Every item carries the registry manifest digest as ``image_digest`` and
    keeps the layer digest assigned by the layer walk.
    """
    items: list[InventoryItem] = []
    warnings: list[str] = []
    ok = failed = 0
    first_error: str | None = None
    scanner = ImageScanner(rpm_reader=rpm_reader)

    def record(msg: str) -> None:
        nonlocal failed, first_error
        failed += 1
        first_error = first_error or msg
        warnings.append(msg)

    try:
        for ref, digest in refs:
            try:
                with tempfile.TemporaryDirectory(prefix="cvesentinel-reg-") as tmp:
                    path = fetcher(ref, Path(tmp))
                    sub = scanner.scan(Target(id=target.id, kind="image", params={"path": str(path)}), ctx)
                if sub.status != "scanned":
                    record(f"{ref}: {sub.reason or sub.status}")
                    continue
                warnings.extend(sub.warnings)
                items.extend(i.model_copy(update={"image_digest": digest}) for i in sub.items)
                ok += 1
            except Exception as exc:  # noqa: BLE001 - one image must not fail the registry
                record(describe_failure(exc, "pull image", ref))
    except Exception as exc:  # noqa: BLE001 - listing failed part-way
        record(describe_failure(exc, operation, target.id))
    if ok == 0 and failed:
        return ScanOutcome(status="failed", reason=first_error, warnings=warnings)
    if ok == 0:
        warnings.append(f"no images found for {target.id}")
    return ScanOutcome(status="scanned", items=items, warnings=warnings)
