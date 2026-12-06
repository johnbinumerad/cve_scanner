"""ImageScanner: inspect container images without running them (Requirements 10.1-10.6).

Accepts a Docker ``docker save`` / OCI tarball, an OCI layout directory, or an
image reference resolved through an injectable fetcher (local Docker daemon or
registry). Layers are walked in order; only relevant files (OS package
databases, lockfiles, SBOMs) are written to disk, always through a containment
check. Items carry the image digest and the digest of the layer that last
provided the file they came from. Nothing is ever executed from the image.
"""
from __future__ import annotations

import hashlib
import json
import posixpath
import tarfile
import tempfile
from collections.abc import Callable
from fnmatch import fnmatch
from pathlib import Path, PurePosixPath

from cve_sentinel.model.inventory import InventoryItem, Target
from cve_sentinel.scan.scanner import ScanContext, ScanOutcome
from cve_sentinel.scanners.binfiles import MAX_BINARY_CANDIDATES, is_binary_candidate
from cve_sentinel.scanners.hostinv import (
    CommandRunner,
    parse_dpkg,
    parse_rpm,
    parse_shared_libs,
    safe_globs,
    subprocess_runner,
)
from cve_sentinel.scanners.lockfiles import LockfileParseError, make_purl, parser_for
from cve_sentinel.scanners.paths import is_within
from cve_sentinel.scanners.remote import ConnectionFailed, RemoteScanError
from cve_sentinel.scanners.sbom import parse_sbom

#: Fetches an image by reference and returns a path to a tarball or OCI layout dir.
ImageFetcher = Callable[[str], Path]
#: Reads an rpm database file and returns ``name\tversion-release`` lines.
RpmReader = Callable[[Path], str]

MAX_FILE_BYTES = 64 * 1024 * 1024

_DPKG_STATUS = "var/lib/dpkg/status"
_APK_DB = "lib/apk/db/installed"
_RPM_DBS = (
    "var/lib/rpm/rpmdb.sqlite", "var/lib/rpm/Packages", "var/lib/rpm/Packages.db",
    "usr/lib/sysimage/rpm/rpmdb.sqlite", "usr/lib/sysimage/rpm/Packages",
    "usr/lib/sysimage/rpm/Packages.db",
)
_SBOM_PATTERNS = ("*.cdx.json", "*.spdx.json", "bom.json")
_SKIP_TOP = ("proc/", "sys/", "dev/")


class ImageFormatError(RemoteScanError):
    """The image archive/layout is not a recognizable Docker or OCI image."""


def docker_daemon_fetcher(runner: CommandRunner | None = None, workdir: Path | None = None) -> ImageFetcher:
    """Export an image with ``docker save`` (no container is created or started)."""
    run = runner or subprocess_runner(timeout_s=600.0)

    def fetch(ref: str) -> Path:
        out = Path(workdir or tempfile.mkdtemp(prefix="cvesentinel-save-")) / "image.tar"
        res = run(["docker", "save", "-o", str(out), ref])
        if res.returncode != 0:
            raise ConnectionFailed(f"docker daemon unreachable or export failed: {res.stderr.strip() or res.returncode}")
        return out

    return fetch


def _norm(name: str) -> str | None:
    """Normalize a tar member name to a relative posix path, or None if it climbs out."""
    if name.startswith("/") or "\x00" in name:
        return None
    parts: list[str] = []
    for p in PurePosixPath(name).parts:
        if p in ("", "."):
            continue
        if p == "..":
            return None
        parts.append(p)
    return "/".join(parts)


class _Extractor:
    """Safe, selective tar extraction into ``dest``."""

    def __init__(self, dest: Path, warnings: list[str], max_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_bytes = max_bytes
        self.dest = dest
        self.warnings = warnings

    @staticmethod
    def _link_ok(rel: str, m: tarfile.TarInfo) -> bool:
        """Links are never created; this only decides whether to warn about them."""
        t = m.linkname
        if "\x00" in t:
            return False
        if m.islnk() or t.startswith("/"):
            return _norm(t.lstrip("/")) is not None  # root-relative (absolute symlinks stay in the rootfs)
        joined = posixpath.normpath(posixpath.join(posixpath.dirname(rel), t))
        return not (joined == ".." or joined.startswith("../"))

    def extract(self, tf: tarfile.TarFile, want: Callable[[str], bool], label: str) -> list[tuple[str, Path | None, bool]]:
        """Return ``(relpath, written path or None, is_whiteout)`` for kept entries."""
        out: list[tuple[str, Path | None, bool]] = []
        for m in tf:
            rel = _norm(m.name)
            if rel is None or not is_within(self.dest, self.dest / (rel or ".")):
                self.warnings.append(f"skipped entry escaping extraction directory in {label}: {m.name!r}")
                continue
            if not rel:
                continue
            if m.issym() or m.islnk():
                if not self._link_ok(rel, m):
                    self.warnings.append(
                        f"skipped link escaping extraction directory in {label}: {m.name!r} -> {m.linkname!r}")
                continue  # links are never materialized
            if m.isdir():
                continue
            if not m.isfile():
                continue  # devices, fifos
            base_name = posixpath.basename(rel)
            if base_name.startswith(".wh."):
                out.append((rel, None, True))
                continue
            if not want(rel):
                out.append((rel, None, False))
                continue
            if m.size > self.max_bytes:
                self.warnings.append(f"skipped oversized file in {label}: {rel}")
                continue
            target_path = self.dest / rel
            f = tf.extractfile(m)
            if f is None:
                continue
            target_path.parent.mkdir(parents=True, exist_ok=True)
            if not is_within(self.dest, target_path):
                self.warnings.append(f"skipped entry escaping extraction directory in {label}: {m.name!r}")
                continue
            with f, open(target_path, "wb") as w:
                while chunk := f.read(1 << 20):
                    w.write(chunk)
            out.append((rel, target_path, False))
        return out


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def _blob(root: Path, digest: str) -> Path:
    alg, _, hexd = digest.partition(":")
    return root / "blobs" / alg / hexd


class _Image:
    def __init__(self, digest: str, layers: list[tuple[str, Path]]) -> None:
        self.digest = digest
        self.layers = layers  # (layer digest, layer archive path), base first


def _load_json(p: Path) -> object:
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ImageFormatError(f"cannot read {p.name}: {exc}") from exc


def _open_layout(root: Path) -> _Image:
    """Resolve a Docker-save or OCI layout directory into digest + ordered layers."""
    mf = root / "manifest.json"
    if mf.is_file():
        data = _load_json(mf)
        if not isinstance(data, list) or not data or not isinstance(data[0], dict):
            raise ImageFormatError("manifest.json must be a non-empty array")
        entry = data[0]
        config_name = str(entry.get("Config", ""))
        layer_names = entry.get("Layers")
        if not isinstance(layer_names, list):
            raise ImageFormatError("manifest.json entry has no Layers")
        cfg_path = root / config_name
        diff_ids: list[str] = []
        if config_name and is_within(root, cfg_path) and cfg_path.is_file():
            cfg = _load_json(cfg_path)
            ids = cfg.get("rootfs", {}).get("diff_ids") if isinstance(cfg, dict) else None
            if isinstance(ids, list) and len(ids) == len(layer_names):
                diff_ids = [str(i) for i in ids]
            image_digest = _sha256_file(cfg_path)
        else:
            image_digest = _sha256_file(mf)
        layers = []
        for i, n in enumerate(layer_names):
            p = root / str(n)
            if not is_within(root, p) or not p.is_file():
                raise ImageFormatError(f"layer missing or outside image: {n}")
            layers.append((diff_ids[i] if diff_ids else _sha256_file(p), p))
        return _Image(image_digest, layers)

    idx = root / "index.json"
    if not idx.is_file():
        raise ImageFormatError("not a Docker or OCI image (no manifest.json or index.json)")
    desc: dict | None = None
    cur: object = _load_json(idx)
    for _ in range(4):  # descend nested indexes
        manifests = cur.get("manifests") if isinstance(cur, dict) else None
        if not manifests or not isinstance(manifests[0], dict):
            raise ImageFormatError("index.json has no manifests")
        desc = manifests[0]
        digest = str(desc.get("digest", ""))
        bp = _blob(root, digest)
        if not digest or not is_within(root, bp) or not bp.is_file():
            raise ImageFormatError(f"manifest blob missing: {digest}")
        cur = _load_json(bp)
        if isinstance(cur, dict) and "layers" in cur:
            break
    if not isinstance(cur, dict) or not isinstance(cur.get("layers"), list):
        raise ImageFormatError("OCI manifest has no layers")
    layers = []
    for ld in cur["layers"]:
        d = str(ld.get("digest", "")) if isinstance(ld, dict) else ""
        p = _blob(root, d)
        if not d or not is_within(root, p) or not p.is_file():
            raise ImageFormatError(f"layer blob missing: {d}")
        layers.append((d, p))
    return _Image(str(desc["digest"]) if desc else "", layers)


def _parse_apk(text: str, location: str) -> list[InventoryItem]:
    items = []
    for block in text.split("\n\n"):
        fields = {ln[0]: ln[2:].strip() for ln in block.splitlines() if len(ln) > 2 and ln[1] == ":"}
        name, ver = fields.get("P"), fields.get("V")
        if name and ver:
            items.append(InventoryItem(name=name, version=ver, ecosystem="apk",
                                       purl=make_purl("apk", name, ver), location=location))
    return items


def _dpkg_status_to_tsv(text: str) -> str:
    lines = []
    for block in text.split("\n\n"):
        f: dict[str, str] = {}
        for ln in block.splitlines():
            if ln[:1] in (" ", "\t") or ":" not in ln:
                continue
            k, _, v = ln.partition(":")
            f[k.strip()] = v.strip()
        status = f.get("Status", "install ok installed")
        if f.get("Package") and f.get("Version") and status.endswith(" installed"):
            lines.append(f"{f['Package']}\t{f['Version']}")
    return "\n".join(lines)


class ImageScanner:
    """Target kind ``image``.

    ``params['path']``: image tarball or OCI layout directory.
    ``params['ref']``: image reference, resolved by the daemon fetcher or, with
    ``params['source'] == 'registry'``, the registry fetcher.
    """

    kind = "image"

    def __init__(
        self,
        daemon_fetcher: ImageFetcher | None = None,
        registry_fetcher: ImageFetcher | None = None,
        rpm_reader: RpmReader | None = None,
    ) -> None:
        self._daemon = daemon_fetcher
        self._registry = registry_fetcher
        self._rpm_reader = rpm_reader

    def scan(self, target: Target, ctx: ScanContext) -> ScanOutcome:
        path, ref = target.params.get("path"), target.params.get("ref")
        if not path and not ref:
            return ScanOutcome(status="failed", reason="missing 'path' or 'ref' parameter")
        warnings: list[str] = []
        try:
            with tempfile.TemporaryDirectory(prefix="cvesentinel-img-") as tmp:
                work = Path(tmp)
                if path:
                    src = Path(path)
                else:
                    src = self._fetch(str(ref), target.params.get("source", "daemon"), work)
                if not src.exists():
                    return ScanOutcome(status="failed", reason=f"image not found: {src}")
                root = src
                if src.is_file():
                    root = work / "image"
                    root.mkdir()
                    try:
                        with tarfile.open(src, "r:*") as tf:
                            _Extractor(root, warnings, max_bytes=1 << 40).extract(
                                tf, lambda r: True,
                                "image archive")
                    except (tarfile.TarError, OSError, EOFError) as exc:
                        return ScanOutcome(status="failed", reason=f"cannot read image archive: {exc}")
                image = _open_layout(root)
                items = self._walk_layers(image, work, ctx, warnings)
        except RemoteScanError as exc:
            return ScanOutcome(status="failed", reason=str(exc), warnings=warnings)
        return ScanOutcome(status="scanned", items=items, warnings=warnings)

    def _fetch(self, ref: str, source: str, work: Path) -> Path:
        fetcher = self._registry if source == "registry" else self._daemon
        if fetcher is None:
            if source == "registry":
                # Default: pull into an OCI layout with skopeo (nothing is started).
                from cve_sentinel.scanners.registry_common import skopeo_fetcher

                registry_pull = skopeo_fetcher()
                return self._wrap(lambda r: registry_pull(r, work), ref)
            fetcher = docker_daemon_fetcher(workdir=work)
        try:
            return Path(fetcher(ref))
        except RemoteScanError:
            raise
        except OSError as exc:
            raise ConnectionFailed(f"cannot fetch image {ref}: {exc}") from exc

    @staticmethod
    def _wrap(fetcher: ImageFetcher, ref: str) -> Path:
        try:
            return Path(fetcher(ref))
        except RemoteScanError:
            raise
        except OSError as exc:
            raise ConnectionFailed(f"cannot fetch image {ref}: {exc}") from exc

    def _walk_layers(self, image: _Image, work: Path, ctx: ScanContext, warnings: list[str]) -> list[InventoryItem]:
        globs, rejected = safe_globs(ctx.fingerprints("shared_lib"))
        warnings.extend(rejected)

        inspector = ctx.binary_inspector
        budget = [MAX_BINARY_CANDIDATES]  # bounded number of layer files handed to the inspector

        def wanted(rel: str) -> bool:
            if rel.startswith(_SKIP_TOP):
                return False
            name = posixpath.basename(rel)
            if inspector is not None and budget[0] > 0 and is_binary_candidate(name):
                budget[0] -= 1
                return True
            return (rel in (_DPKG_STATUS, _APK_DB) or rel in _RPM_DBS
                    or parser_for(name) is not None
                    or any(fnmatch(name, p) for p in _SBOM_PATTERNS))

        state: dict[str, tuple[str, list[InventoryItem]]] = {}  # image path -> (layer digest, items)
        for n, (digest, archive) in enumerate(image.layers):
            dest = work / f"layer{n}"
            dest.mkdir()
            try:
                with tarfile.open(archive, "r:*") as tf:
                    entries = _Extractor(dest, warnings).extract(tf, wanted, f"layer {digest}")
            except (tarfile.TarError, OSError, EOFError) as exc:
                warnings.append(f"cannot read layer {digest}: {exc}")
                continue
            for rel, written, whiteout in entries:
                if whiteout:
                    self._whiteout(state, rel)
                    continue
                loc = "/" + rel
                if written is not None:
                    base = posixpath.basename(rel)
                    inventory_file = (rel in (_DPKG_STATUS, _APK_DB) or rel in _RPM_DBS
                                      or parser_for(base) is not None
                                      or any(fnmatch(base, pat) for pat in _SBOM_PATTERNS))
                    found = self._items_for(rel, written, loc, warnings) if inventory_file else []
                    if globs and any(fnmatch(posixpath.basename(rel), g) for g in globs):
                        found = found + parse_shared_libs(loc)
                    if inspector is not None and is_binary_candidate(posixpath.basename(rel)):
                        found = found + [i.model_copy(update={"location": loc})
                                         for i in inspector.inspect(str(written))]
                    state[loc] = (digest, found)
                elif globs and any(fnmatch(posixpath.basename(rel), g) for g in globs):
                    state[loc] = (digest, parse_shared_libs(loc))
        out: list[InventoryItem] = []
        seen = set()
        for loc in sorted(state):
            digest, items = state[loc]
            for it in items:
                it = it.model_copy(update={"image_digest": image.digest, "layer_digest": digest})
                key = (it.name, it.version, it.location, it.layer_digest)
                if key not in seen:
                    seen.add(key)
                    out.append(it)
        return out

    @staticmethod
    def _whiteout(state: dict, rel: str) -> None:
        d, _, base = rel.rpartition("/")
        prefix = "/" + (d + "/" if d else "")
        if base == ".wh..wh..opq":
            for k in [k for k in state if k.startswith(prefix)]:
                del state[k]
            return
        gone = prefix + base[len(".wh."):]
        for k in [k for k in state if k == gone or k.startswith(gone + "/")]:
            del state[k]

    def _items_for(self, rel: str, p: Path, loc: str, warnings: list[str]) -> list[InventoryItem]:
        def relocate(items: list[InventoryItem]) -> list[InventoryItem]:
            return [i.model_copy(update={"location": loc}) for i in items]

        try:
            if rel == _DPKG_STATUS:
                text = p.read_text(encoding="utf-8", errors="replace")
                return relocate(parse_dpkg(_dpkg_status_to_tsv(text)))
            if rel == _APK_DB:
                return _parse_apk(p.read_text(encoding="utf-8", errors="replace"), loc)
            if rel in _RPM_DBS:
                if self._rpm_reader is None:
                    warnings.append(f"rpm database found at {loc} but no rpm reader is configured")
                    return []
                return relocate(parse_rpm(self._rpm_reader(p)))
            text = p.read_text(encoding="utf-8", errors="replace")
            if any(fnmatch(posixpath.basename(rel), pat) for pat in _SBOM_PATTERNS):
                return parse_sbom(text, loc)
            parser = parser_for(rel)
            return parser(text, loc) if parser else []
        except LockfileParseError as exc:
            warnings.append(f"parse error: {exc.path}: {exc.reason}")
        except Exception as exc:  # noqa: BLE001 - one bad file must not fail the image
            warnings.append(f"cannot read {loc}: {exc}")
        return []
