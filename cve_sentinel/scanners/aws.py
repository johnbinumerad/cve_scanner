"""AwsScanner: read-only AWS inventory (Requirements 11.1-11.7).

Target kinds handled (one scanner instance per kind, see :func:`aws_scanners`):

* ``aws-ec2`` - ``params['instance_id']`` (+ optional ``region``). Inventory is
  collected with SSM Run Command running a read-only script. Instances that are
  not managed by (or not online in) Systems Manager are reported as *skipped*
  with the reason (11.2).
* ``ecr`` - ``params['repository']`` (+ optional ``region``, ``tag`` or
  ``digest``, ``registry_id``). Manifest and layers are pulled through the ECR
  API and walked with :class:`ImageScanner`; without ``tag``/``digest`` the most
  recently pushed image is scanned (11.3).
* ``lambda`` - optional ``region`` and ``function`` filter. Every function in the
  selected regions is listed (paginated); the runtime identifier and the items of
  the zip package or container image are recorded (11.4).

Credentials come only from the standard AWS credential chain (environment,
shared config, instance role). They are never read from configuration or target
parameters (11.5). Regions come from ``params['region']`` or
``config.cloud.aws_regions``. Only read-only calls are issued, apart from SSM
``SendCommand`` which runs the read-only inventory script (11.6). Authorization
failures are reported with the denied action name and the target (11.7).
Failures in one region, function or image never abort the others.
"""
from __future__ import annotations

import hashlib
import json
import re
import shlex
import tempfile
import time
import zipfile
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path, PurePosixPath
from typing import Any

from cve_sentinel.errors import lazy_import
from cve_sentinel.model.inventory import InventoryItem, Target
from cve_sentinel.scan.scanner import ScanContext, ScanOutcome
from cve_sentinel.scanners.hostinv import (
    DPKG_CMD,
    RPM_CMD,
    WINDOWS_UNINSTALL_PS,
    find_command,
    parse_dpkg,
    parse_rpm,
    parse_shared_libs,
    parse_windows_uninstall,
    safe_globs,
)
from cve_sentinel.scanners.image import ImageScanner
from cve_sentinel.scanners.lockfiles import LockfileParseError, make_purl, parser_for
from cve_sentinel.scanners.remote import CredentialsError, RemoteScanError, reject_inline_secrets

#: ``(service_name, region_or_None) -> boto3-style client``. Injectable for tests.
ClientFactory = Callable[[str, "str | None"], Any]
#: ``(url, destination, max_bytes)``: download a presigned URL to ``destination``.
BlobDownloader = Callable[[str, Path, int], None]

_FORBIDDEN_PARAMS = (
    "access_key", "access_key_id", "aws_access_key_id", "secret_access_key",
    "aws_secret_access_key", "session_token", "aws_session_token", "profile",
)
_DENIED_CODES = frozenset({
    "AccessDenied", "AccessDeniedException", "UnauthorizedOperation",
    "UnauthorizedAccess", "AuthorizationError", "Forbidden",
})
_TERMINAL = {"Success", "Failed", "Cancelled", "TimedOut", "Cancelling"}
_SSM_OUTPUT_LIMIT = 24000
MAX_LAYER_BYTES = 2 * 1024 * 1024 * 1024
MAX_PACKAGE_BYTES = 64 * 1024 * 1024
_MAX_ENTRY_BYTES = 16 * 1024 * 1024
_ECR_URI = re.compile(
    r"^(?P<registry>\d{12})\.dkr\.ecr(?:-fips)?\.(?P<region>[a-z0-9-]+)\.amazonaws\.com(?:\.cn)?/"
    r"(?P<repo>[^:@]+)(?::(?P<tag>[^@]+))?(?:@(?P<digest>sha256:[0-9a-f]{64}))?$"
)


class AwsApiError(RemoteScanError):
    """A non-authorization AWS API failure for one resource."""


class AwsAccessDenied(RemoteScanError):
    """Authorization failure; carries the denied action and the target (11.7)."""

    def __init__(self, action: str, target: str) -> None:
        self.action = action
        self.target = target
        super().__init__(f"access denied for {action} on {target}")


def _error_code(exc: BaseException) -> str:
    resp = getattr(exc, "response", None)
    if isinstance(resp, Mapping):
        err = resp.get("Error")
        if isinstance(err, Mapping):
            return str(err.get("Code", ""))
    return ""


def _call(action: str, target: str, fn: Callable[..., Any], **kwargs: Any) -> Any:
    """Invoke one API function, mapping failures to AwsAccessDenied / AwsApiError."""
    try:
        return fn(**kwargs)
    except Exception as exc:  # noqa: BLE001 - botocore errors are only known at runtime
        code = _error_code(exc)
        if code in _DENIED_CODES:
            raise AwsAccessDenied(action, target) from exc
        if code:
            raise AwsApiError(f"{action} on {target} failed: {code}") from exc
        if isinstance(exc, RemoteScanError):
            raise
        raise AwsApiError(f"{action} on {target} failed: {type(exc).__name__}: {exc}") from exc


def _pages(
    action: str, target: str, fn: Callable[..., Any], key: str,
    req_token: str, resp_token: str, **kwargs: Any,
) -> Iterable[Any]:
    token: str | None = None
    while True:
        args = dict(kwargs)
        if token:
            args[req_token] = token
        resp = _call(action, target, fn, **args)
        yield from resp.get(key) or []
        token = resp.get(resp_token)
        if not token:
            return


def default_client_factory(service: str, region: str | None) -> Any:
    """boto3 client using the default credential chain only (lazy import, extra ``aws``)."""
    boto3 = lazy_import("boto3", "aws")
    return boto3.client(service, region_name=region) if region else boto3.client(service)


def default_downloader(url: str, dest: Path, max_bytes: int) -> None:
    """Stream a presigned https URL to ``dest`` enforcing a size cap."""
    if not url.lower().startswith("https://"):
        raise AwsApiError("refusing to download from a non-https URL")
    httpx = lazy_import("httpx", "aws")
    size = 0
    with httpx.stream("GET", url, timeout=60.0, follow_redirects=False) as resp:
        resp.raise_for_status()
        with open(dest, "wb") as f:
            for chunk in resp.iter_bytes(1 << 20):
                size += len(chunk)
                if size > max_bytes:
                    raise AwsApiError(f"download exceeds {max_bytes} bytes")
                f.write(chunk)


# --- SSM inventory scripts -------------------------------------------------

_SECTIONS = ("dpkg", "rpm", "libs")


def build_linux_script(shared_lib_globs: Iterable[str]) -> str:
    """Read-only shell script printing ``###section`` delimited query output."""
    parts = [
        f"echo '###dpkg'; {shlex.join(DPKG_CMD)} 2>/dev/null || true",
        f"echo '###rpm'; {shlex.join(RPM_CMD)} 2>/dev/null || true",
    ]
    globs, _ = safe_globs(list(shared_lib_globs))
    if globs:
        parts.append(f"echo '###libs'; {shlex.join(find_command(globs))} 2>/dev/null || true")
    return "\n".join(parts)


def _split_sections(text: str) -> dict[str, str]:
    out: dict[str, list[str]] = {}
    cur: str | None = None
    for line in text.splitlines():
        if line.startswith("###") and line[3:].strip() in _SECTIONS:
            cur = line[3:].strip()
            out.setdefault(cur, [])
        elif cur is not None:
            out[cur].append(line)
    return {k: "\n".join(v) for k, v in out.items()}


def _annotate(items: list[InventoryItem], prefix: str) -> list[InventoryItem]:
    return [i.model_copy(update={"location": f"{prefix}:{i.location}"}) for i in items]


# --- Lambda helpers --------------------------------------------------------

_RUNTIME_VERSION = re.compile(r"(\d[\d.]*[a-z]?(?:\.x)?)$")


def runtime_item(runtime: str, location: str, image_digest: str | None = None) -> InventoryItem:
    m = _RUNTIME_VERSION.search(runtime)
    return InventoryItem(
        name=runtime, version=m.group(1) if m else "unknown", ecosystem="lambda-runtime",
        location=location, image_digest=image_digest,
    )


def _metadata_field(text: str, field: str) -> str | None:
    for line in text.splitlines():
        if not line:
            break
        k, _, v = line.partition(":")
        if k.strip().lower() == field:
            return v.strip() or None
    return None


def scan_zip_package(path: Path, location_prefix: str, warnings: list[str]) -> list[InventoryItem]:
    """Read lockfiles / package metadata straight from a zip; nothing is extracted."""
    items: list[InventoryItem] = []
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as exc:
        warnings.append(f"{location_prefix}: cannot read package archive: {exc}")
        return items
    with zf:
        for info in zf.infolist():
            name = info.filename
            if info.is_dir():
                continue
            parts = PurePosixPath(name).parts
            if name.startswith("/") or ".." in parts or "\x00" in name:
                warnings.append(f"{location_prefix}: skipped unsafe archive entry {name!r}")
                continue
            parent = PurePosixPath(name).parent.name
            base = PurePosixPath(name).name
            is_meta = parent.endswith(".dist-info") and base == "METADATA"
            is_pkg_json = base == "package.json" and "node_modules" in parts
            parser = None if (is_meta or is_pkg_json) else parser_for(name)
            if not (is_meta or is_pkg_json or parser):
                continue
            if info.file_size > _MAX_ENTRY_BYTES:
                warnings.append(f"{location_prefix}: skipped oversized entry {name!r}")
                continue
            try:
                text = zf.read(info).decode("utf-8", errors="replace")
                loc = f"{location_prefix}:{name}"
                if is_meta:
                    n, v = _metadata_field(text, "name"), _metadata_field(text, "version")
                    if n and v:
                        items.append(InventoryItem(name=n, version=v, ecosystem="pypi",
                                                   purl=make_purl("pypi", n.lower(), v), location=loc))
                elif is_pkg_json:
                    data = json.loads(text)
                    n, v = data.get("name"), data.get("version")
                    if isinstance(n, str) and isinstance(v, str):
                        items.append(InventoryItem(name=n, version=v, ecosystem="npm",
                                                   purl=make_purl("npm", n, v), location=loc))
                elif parser:
                    items.extend(parser(text, loc))
            except (LockfileParseError, ValueError, AttributeError, zipfile.BadZipFile, RuntimeError) as exc:
                warnings.append(f"{location_prefix}: cannot parse {name}: {exc}")
    return items


# --- Scanner ---------------------------------------------------------------


class AwsScanner:
    """Read-only AWS scanner for one target kind (``aws-ec2``, ``ecr`` or ``lambda``)."""

    def __init__(
        self,
        kind: str = "aws-ec2",
        client_factory: ClientFactory | None = None,
        downloader: BlobDownloader | None = None,
        poll_interval_s: float = 2.0,
        command_timeout_s: float = 300.0,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if kind not in ("aws-ec2", "ecr", "lambda"):
            raise ValueError(f"unsupported AWS target kind: {kind}")
        self.kind = kind
        self._factory = client_factory or default_client_factory
        self._download = downloader or default_downloader
        self._poll = poll_interval_s
        self._max_polls = max(1, int(command_timeout_s / max(poll_interval_s, 0.001)))
        self._sleep = sleep

    # -- entry point --
    def scan(self, target: Target, ctx: ScanContext) -> ScanOutcome:
        try:
            reject_inline_secrets(target.params)
            for k in target.params:
                if k.lower() in _FORBIDDEN_PARAMS:
                    raise CredentialsError(
                        f"target parameter '{k}' is not allowed; AWS credentials come from the default chain"
                    )
        except CredentialsError as exc:
            return ScanOutcome(status="failed", reason=str(exc))
        regions = self._regions(target, ctx)
        handler = {"aws-ec2": self._scan_ec2, "ecr": self._scan_ecr, "lambda": self._scan_lambda}[self.kind]
        return handler(target, ctx, regions)

    @staticmethod
    def _regions(target: Target, ctx: ScanContext) -> list[str | None]:
        r = target.params.get("region")
        if r:
            return [r]
        configured = list(ctx.config.cloud.aws_regions)
        return list(configured) if configured else [None]  # None -> default region from the chain

    @staticmethod
    def _rname(region: str | None) -> str:
        return region or "default-region"

    # -- EC2 via SSM --
    def _scan_ec2(self, target: Target, ctx: ScanContext, regions: list[str | None]) -> ScanOutcome:
        iid = target.params.get("instance_id")
        if not iid:
            return ScanOutcome(status="failed", reason="missing 'instance_id' parameter")
        errors: list[str] = []
        offline: str | None = None
        for region in regions:
            where = f"{iid} ({self._rname(region)})"
            try:
                ssm = self._factory("ssm", region)
                info = list(_pages(
                    "ssm:DescribeInstanceInformation", where, ssm.describe_instance_information,
                    "InstanceInformationList", "NextToken", "NextToken",
                    Filters=[{"Key": "InstanceIds", "Values": [iid]}],
                ))
                info = [i for i in info if i.get("InstanceId", iid) == iid]
                if not info:
                    continue
                entry = info[0]
                if entry.get("PingStatus", "Online") != "Online":
                    offline = f"instance {iid} is managed by Systems Manager but not online ({entry['PingStatus']})"
                    continue
                return self._run_inventory(ssm, iid, where, str(entry.get("PlatformType", "Linux")), ctx)
            except AwsAccessDenied as exc:
                errors.append(str(exc))
            except RemoteScanError as exc:
                errors.append(str(exc))
        if errors:
            return ScanOutcome(status="failed", reason="; ".join(errors))
        if offline:
            return ScanOutcome(status="skipped", reason=offline)
        names = ", ".join(self._rname(r) for r in regions)
        return ScanOutcome(
            status="skipped",
            reason=f"instance {iid} is not managed by AWS Systems Manager (searched: {names})",
        )

    def _run_inventory(self, ssm: Any, iid: str, where: str, platform: str, ctx: ScanContext) -> ScanOutcome:
        windows = platform.lower() == "windows"
        warnings: list[str] = []
        if windows:
            doc, commands = "AWS-RunPowerShellScript", [WINDOWS_UNINSTALL_PS]
        else:
            doc, commands = "AWS-RunShellScript", [build_linux_script(ctx.fingerprints("shared_lib"))]
        try:
            sent = _call("ssm:SendCommand", where, ssm.send_command, InstanceIds=[iid],
                         DocumentName=doc, Parameters={"commands": commands},
                         Comment="CVE_Sentinel read-only inventory")
            cid = sent["Command"]["CommandId"]
            inv = self._wait(ssm, cid, iid, where)
        except AwsAccessDenied as exc:
            return ScanOutcome(status="failed", reason=str(exc))
        except (RemoteScanError, KeyError) as exc:
            return ScanOutcome(status="failed", reason=f"inventory command failed for {where}: {exc}")
        status = inv.get("Status")
        out = str(inv.get("StandardOutputContent") or "")
        if status != "Success":
            err = str(inv.get("StandardErrorContent") or "").strip()[:200]
            return ScanOutcome(status="failed", reason=f"inventory command for {where} ended {status}: {err}".rstrip(": "))
        if len(out) >= _SSM_OUTPUT_LIMIT:
            warnings.append(f"{where}: SSM output reached {_SSM_OUTPUT_LIMIT} characters and may be truncated")
        try:
            if windows:
                items = parse_windows_uninstall(out)
            else:
                sec = _split_sections(out)
                items = parse_dpkg(sec.get("dpkg", "")) + parse_rpm(sec.get("rpm", ""))
                items += parse_shared_libs(sec.get("libs", ""))
        except ValueError as exc:
            return ScanOutcome(status="failed", reason=f"cannot parse inventory from {where}: {exc}", warnings=warnings)
        return ScanOutcome(status="scanned", items=_annotate(items, f"aws-ec2:{iid}"), warnings=warnings)

    def _wait(self, ssm: Any, cid: str, iid: str, where: str) -> dict[str, Any]:
        for _ in range(self._max_polls):
            try:
                inv = _call("ssm:GetCommandInvocation", where, ssm.get_command_invocation,
                            CommandId=cid, InstanceId=iid)
            except AwsApiError as exc:
                if "InvocationDoesNotExist" not in str(exc):
                    raise
            else:
                if inv.get("Status") in _TERMINAL:
                    return inv
            self._sleep(self._poll)
        raise AwsApiError(f"timed out waiting for command {cid} on {where}")

    # -- ECR --
    def _scan_ecr(self, target: Target, ctx: ScanContext, regions: list[str | None]) -> ScanOutcome:
        repo = target.params.get("repository")
        if not repo:
            return ScanOutcome(status="failed", reason="missing 'repository' parameter")
        errors: list[str] = []
        for region in regions:
            where = f"{repo} ({self._rname(region)})"
            try:
                ecr = self._factory("ecr", region)
                sel = self._select_image(ecr, repo, target.params, where)
            except AwsAccessDenied as exc:
                errors.append(str(exc))
                continue
            except RemoteScanError as exc:
                errors.append(str(exc))
                continue
            if sel is None:
                errors.append(f"image not found in {where}")
                continue
            warnings: list[str] = []
            try:
                items = self._scan_ecr_image(ecr, repo, sel, ctx, where, warnings, target.params.get("registry_id"))
            except AwsAccessDenied as exc:
                return ScanOutcome(status="failed", reason=str(exc), warnings=warnings)
            except RemoteScanError as exc:
                return ScanOutcome(status="failed", reason=str(exc), warnings=warnings)
            return ScanOutcome(status="scanned", items=items, warnings=warnings)
        return ScanOutcome(status="failed", reason="; ".join(errors) or f"repository {repo} not found")

    def _select_image(self, ecr: Any, repo: str, params: Mapping[str, str], where: str) -> str | None:
        """Return the digest of the image to scan, or None when nothing matches."""
        if params.get("digest"):
            return params["digest"]
        kwargs: dict[str, Any] = {"repositoryName": repo}
        if params.get("registry_id"):
            kwargs["registryId"] = params["registry_id"]
        if params.get("tag"):
            kwargs["imageIds"] = [{"imageTag": params["tag"]}]
        details = list(_pages("ecr:DescribeImages", where, ecr.describe_images, "imageDetails",
                              "nextToken", "nextToken", **kwargs))
        if not details:
            return None
        newest = max(details, key=lambda d: str(d.get("imagePushedAt", "")))
        return str(newest["imageDigest"])

    def _scan_ecr_image(self, ecr: Any, repo: str, digest: str, ctx: ScanContext, where: str,
                        warnings: list[str], registry_id: str | None = None) -> list[InventoryItem]:
        base: dict[str, Any] = {"repositoryName": repo}
        if registry_id:
            base["registryId"] = registry_id
        accepted = [
            "application/vnd.docker.distribution.manifest.v2+json",
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.list.v2+json",
            "application/vnd.oci.image.index.v1+json",
        ]

        def get_manifest(d: str) -> tuple[str, dict[str, Any]]:
            resp = _call("ecr:BatchGetImage", where, ecr.batch_get_image, imageIds=[{"imageDigest": d}],
                         acceptedMediaTypes=accepted, **base)
            images = resp.get("images") or []
            if not images:
                raise AwsApiError(f"ecr:BatchGetImage on {where} returned no image for {d}")
            raw = images[0]["imageManifest"]
            try:
                return raw, json.loads(raw)
            except ValueError as exc:
                raise AwsApiError(f"invalid manifest for {d} in {where}") from exc

        raw, manifest = get_manifest(digest)
        if isinstance(manifest.get("manifests"), list):  # image index: prefer linux/amd64
            cands = [m for m in manifest["manifests"] if isinstance(m, dict)]
            pick = next((m for m in cands if (m.get("platform") or {}).get("os") == "linux"
                         and (m.get("platform") or {}).get("architecture") == "amd64"), cands[0] if cands else None)
            if pick is None:
                raise AwsApiError(f"image index {digest} in {where} has no manifests")
            digest = str(pick["digest"])
            raw, manifest = get_manifest(digest)
        mdigest = "sha256:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()
        if mdigest != digest and digest.startswith("sha256:"):
            raise AwsApiError(f"manifest digest mismatch for {digest} in {where}")
        with tempfile.TemporaryDirectory(prefix="cvesentinel-ecr-") as tmp:
            root = Path(tmp) / "layout"
            blobs = root / "blobs" / "sha256"
            blobs.mkdir(parents=True)
            (blobs / digest.split(":", 1)[1]).write_text(raw, encoding="utf-8")
            (root / "index.json").write_text(json.dumps({"manifests": [{"digest": digest}]}), encoding="utf-8")
            for layer in manifest.get("layers") or []:
                ld = str(layer.get("digest", ""))
                if not re.fullmatch(r"sha256:[0-9a-f]{64}", ld):
                    raise AwsApiError(f"unsupported layer digest {ld!r} in {where}")
                url = _call("ecr:GetDownloadUrlForLayer", where, ecr.get_download_url_for_layer,
                            layerDigest=ld, **base)["downloadUrl"]
                dest = blobs / ld.split(":", 1)[1]
                try:
                    self._download(url, dest, MAX_LAYER_BYTES)
                except RemoteScanError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    raise AwsApiError(f"cannot download layer {ld} of {where}: {exc}") from exc
                h = hashlib.sha256()
                with open(dest, "rb") as f:
                    while chunk := f.read(1 << 20):
                        h.update(chunk)
                if "sha256:" + h.hexdigest() != ld:
                    raise AwsApiError(f"layer digest mismatch for {ld} in {where}")
            sub = ImageScanner(registry_fetcher=lambda _ref: root).scan(
                Target(id=f"ecr:{repo}@{digest}", kind="image", params={"ref": repo, "source": "registry"}), ctx)
        warnings.extend(sub.warnings)
        if sub.status != "scanned":
            raise AwsApiError(f"image scan of {where} failed: {sub.reason}")
        return sub.items

    # -- Lambda --
    def _scan_lambda(self, target: Target, ctx: ScanContext, regions: list[str | None]) -> ScanOutcome:
        only = target.params.get("function")
        items: list[InventoryItem] = []
        warnings: list[str] = []
        errors: list[str] = []
        ok = False
        for region in regions:
            rn = self._rname(region)
            try:
                lam = self._factory("lambda", region)
                funcs = list(_pages("lambda:ListFunctions", rn, lam.list_functions, "Functions",
                                    "Marker", "NextMarker"))
            except RemoteScanError as exc:
                errors.append(str(exc))
                continue
            ok = True
            for fn in funcs:
                name = str(fn.get("FunctionName", ""))
                if not name or (only and only not in (name, fn.get("FunctionArn"))):
                    continue
                try:
                    items.extend(self._scan_function(lam, fn, region, ctx, warnings))
                except RemoteScanError as exc:
                    warnings.append(f"lambda {name} ({rn}): {exc}")
        if not ok:
            return ScanOutcome(status="failed", reason="; ".join(errors) or "no regions scanned")
        warnings = errors + warnings
        return ScanOutcome(status="scanned", items=items, warnings=warnings)

    def _scan_function(self, lam: Any, fn: Mapping[str, Any], region: str | None, ctx: ScanContext,
                       warnings: list[str]) -> list[InventoryItem]:
        name = str(fn["FunctionName"])
        rn = self._rname(region)
        loc = f"lambda:{rn}:{name}"
        where = f"{name} ({rn})"
        detail = _call("lambda:GetFunction", where, lam.get_function, FunctionName=name)
        code = detail.get("Code") or {}
        if fn.get("PackageType") == "Image" or code.get("ImageUri"):
            return self._lambda_image(code, region, ctx, loc, where, warnings)
        items: list[InventoryItem] = []
        runtime = fn.get("Runtime")
        if runtime:
            items.append(runtime_item(str(runtime), loc))
        url = code.get("Location")
        if not url:
            warnings.append(f"lambda {where}: no package location returned")
            return items
        with tempfile.TemporaryDirectory(prefix="cvesentinel-lambda-") as tmp:
            dest = Path(tmp) / "package.zip"
            try:
                self._download(str(url), dest, MAX_PACKAGE_BYTES)
            except RemoteScanError:
                raise
            except Exception as exc:  # noqa: BLE001
                raise AwsApiError(f"cannot download package: {exc}") from exc
            items.extend(scan_zip_package(dest, loc, warnings))
        return items

    def _lambda_image(self, code: Mapping[str, Any], region: str | None, ctx: ScanContext,
                      loc: str, where: str, warnings: list[str]) -> list[InventoryItem]:
        uri = str(code.get("ResolvedImageUri") or code.get("ImageUri") or "")
        m = _ECR_URI.match(uri)
        digest = (m.group("digest") if m else None) or (uri.split("@", 1)[1] if "@" in uri else None)
        if not m or not digest:
            warnings.append(f"lambda {where}: image {uri or '<unknown>'} is not a digest-pinned ECR image; digest only")
            repo = uri.split("@", 1)[0] or "lambda-image"
            return [InventoryItem(name=repo, version="unknown", ecosystem="oci", location=loc,
                                  image_digest=digest)]
        ecr = self._factory("ecr", m.group("region"))
        sub_warn: list[str] = []
        items = self._scan_ecr_image(ecr, m.group("repo"), digest, ctx, where, sub_warn, m.group("registry"))
        warnings.extend(sub_warn)
        return [i.model_copy(update={"location": f"{loc}:{i.location}",
                                     "image_digest": i.image_digest or digest}) for i in items]


def aws_scanners(**kwargs: Any) -> list[AwsScanner]:
    """One scanner per AWS target kind, ready to hand to the scan engine."""
    return [AwsScanner(kind=k, **kwargs) for k in ("aws-ec2", "ecr", "lambda")]
