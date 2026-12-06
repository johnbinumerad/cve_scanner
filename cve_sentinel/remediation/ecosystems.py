"""Upgrade command templates per ecosystem / package manager (text only, Req 18.1, 18.5, 18.8)."""

from __future__ import annotations

import shlex

# Default package manager per ecosystem (purl type).
DEFAULT_MANAGER: dict[str, str] = {
    "npm": "npm",
    "pypi": "pip",
    "nuget": "dotnet",
    "deb": "apt",
    "rpm": "yum",
}

_TEMPLATES: dict[str, str] = {
    "npm": "npm install {name}@{version}",
    "yarn": "yarn add {name}@{version}",
    "pip": "pip install --upgrade {name}=={version}",
    "poetry": "poetry add {name}@{version}",
    "apt": "apt-get install --only-upgrade {name}={version}",
    "yum": "yum update {name}-{version}",
    "dotnet": "dotnet add package {name} --version {version}",
}

# Value-formatting per manager: npm/yarn/poetry glue name@version into one token.
_JOINED = {"npm": "@", "yarn": "@", "poetry": "@", "pip": "==", "apt": "=", "yum": "-"}

MANAGERS = tuple(_TEMPLATES)


def upgrade_command(
    ecosystem: str | None, manager: str | None, name: str, version: str
) -> str | None:
    """Return a shell command string, or None when no template applies.

    The string is never executed; arguments are shell-quoted for safe copy/paste.
    """
    mgr = (manager or "").lower() or DEFAULT_MANAGER.get((ecosystem or "").lower())
    if mgr not in _TEMPLATES:
        return None
    if mgr == "dotnet":
        return f"dotnet add package {shlex.quote(name)} --version {shlex.quote(version)}"
    prefix = _TEMPLATES[mgr].split("{name}")[0]
    joined = shlex.quote(f"{name}{_JOINED[mgr]}{version}")
    return f"{prefix}{joined}"
