"""Target spec parsing for ``--target`` (Requirements 20.1, 7, 8-13).

Syntax: ``kind[:primary][,key=value ...]``. The *primary* value maps to the main
parameter of each kind (see ``_PRIMARY``); extra ``key=value`` pairs set any other
parameter understood by the scanner. Credential-like keys are rejected: secrets
come only from the environment or provider credential chains (Req 7.7).

Examples::

    local
    linux:admin@host.example:2222
    windows:win01,scheme=http
    path:/srv/app,sbom=/srv/app/bom.json
    image:registry.example/app:1.2      image:./app.tar
    aws-ec2:i-0abc,region=us-east-1     ecr:team/app,tag=latest
    lambda,region=eu-west-1             azure-vm:vm1,subscription=SUB
    acr:myregistry                      gcp-gce:web-1,project=p,zone=z
    gcp-ar:repo,project=p,location=l    k8s:my-context,namespaces=a;b
"""
from __future__ import annotations

import re
from collections.abc import Callable

from cve_sentinel.config.loader import SECRET_KEY_PATTERN
from cve_sentinel.errors import UsageError
from cve_sentinel.model.inventory import Target

TARGET_KINDS: tuple[str, ...] = (
    "linux", "windows", "local", "path", "image", "aws-ec2", "ecr", "lambda",
    "azure-vm", "acr", "gcp-gce", "gcp-ar", "k8s",
)

#: kind -> (primary parameter name or None, primary required?)
_PRIMARY: dict[str, tuple[str | None, bool]] = {
    "local": ("path", False),
    "linux": (None, True),       # [user@]host[:port], handled specially
    "windows": (None, True),     # host[:port], handled specially
    "path": ("path", True),
    "image": (None, True),       # ref or tarball path, handled specially
    "aws-ec2": ("instance_id", True),
    "ecr": ("repository", True),
    "lambda": ("function", False),
    "azure-vm": ("vm", False),
    "acr": ("registry", True),
    "gcp-gce": ("instance", False),
    "gcp-ar": ("repository", False),
    "k8s": ("context", False),
}

#: Parameters that must be present after parsing (primary or extras).
_REQUIRED: dict[str, tuple[str, ...]] = {
    "gcp-gce": ("zone",),
    "gcp-ar": ("location",),
}

_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_HOSTPORT_RE = re.compile(r"^(?P<host>\[[0-9A-Fa-f:.]+\]|[^:@\s,]+)(?::(?P<port>\d+))?$")
_TAR_SUFFIXES = (".tar", ".tar.gz", ".tgz")


def _split(value: str) -> tuple[str, dict[str, str]]:
    """Split ``primary,k=v,k=v``: trailing ``k=v`` pieces are extras."""
    parts = value.split(",") if value else []
    extras: list[str] = []
    while parts and "=" in parts[-1] and _KEY_RE.match(parts[-1].split("=", 1)[0]):
        extras.insert(0, parts.pop())
    kv: dict[str, str] = {}
    for item in extras:
        key, _, val = item.partition("=")
        if key in kv:
            raise UsageError(f"duplicate target parameter '{key}'")
        kv[key] = val
    return ",".join(parts), kv


def _host(kind: str, text: str, user_allowed: bool) -> dict[str, str]:
    params: dict[str, str] = {}
    if user_allowed and "@" in text:
        user, _, text = text.rpartition("@")
        if not user:
            raise UsageError(f"invalid {kind} target: empty user")
        params["user"] = user
    m = _HOSTPORT_RE.match(text)
    if not m:
        raise UsageError(f"invalid {kind} target host: {text!r}")
    params["host"] = m.group("host")
    if m.group("port"):
        port = int(m.group("port"))
        if not 1 <= port <= 65535:
            raise UsageError(f"invalid {kind} target port: {port}")
        params["port"] = str(port)
    return params


def _image(text: str) -> dict[str, str]:
    if text.endswith(_TAR_SUFFIXES) or text.startswith(("/", "./", "../", "~")):
        return {"path": text}
    return {"ref": text}


_SPECIAL: dict[str, Callable[[str], dict[str, str]]] = {
    "linux": lambda t: _host("linux", t, True),
    "windows": lambda t: _host("windows", t, False),
    "image": _image,
}


def parse_target(spec: str) -> Target:
    """Parse one ``--target`` value into a ``Target`` or raise ``UsageError``."""
    if not isinstance(spec, str) or not spec.strip():
        raise UsageError("empty --target value")
    spec = spec.strip()
    kind, sep, rest = spec.partition(":")
    # ``lambda,region=x`` has no ':' separator; split kind from extras on ','.
    if not sep and "," in kind:
        kind, _, rest = kind.partition(",")
        rest = "," + rest
    if kind not in TARGET_KINDS:
        raise UsageError(
            f"unknown target kind {kind!r} in --target {spec!r}; "
            f"valid kinds: {', '.join(TARGET_KINDS)}"
        )
    primary, extras = _split(rest.lstrip(",") if rest.startswith(",") else rest)
    for key in extras:
        if SECRET_KEY_PATTERN.search(key):
            raise UsageError(
                f"target parameter '{key}' is not allowed; supply credentials "
                "via environment variables or provider credential chains"
            )
    name, required = _PRIMARY[kind]
    params: dict[str, str] = {}
    if primary:
        if kind in _SPECIAL:
            params.update(_SPECIAL[kind](primary))
        else:
            assert name is not None
            params[name] = primary
    elif required:
        raise UsageError(f"--target {spec!r}: kind '{kind}' requires a value, e.g. '{kind}:<value>'")
    overlap = set(params) & set(extras)
    if overlap:
        raise UsageError(f"--target {spec!r}: parameter(s) given twice: {', '.join(sorted(overlap))}")
    params.update(extras)
    for req in _REQUIRED.get(kind, ()):
        if req not in params:
            raise UsageError(f"--target {spec!r}: kind '{kind}' requires parameter '{req}'")
    return Target(id=spec, kind=kind, params=params)  # type: ignore[arg-type]


def parse_targets(specs: list[str]) -> list[Target]:
    targets = [parse_target(s) for s in specs]
    seen: set[str] = set()
    for t in targets:
        if t.id in seen:
            raise UsageError(f"duplicate --target {t.id!r}")
        seen.add(t.id)
    return targets
