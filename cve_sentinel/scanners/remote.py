"""Shared remote-scan errors and credential lookup (Requirements 8.1, 8.7, 8.8).

Credentials are read only from the environment (or the SSH agent); they are
never accepted from configuration or target parameters.
"""
from __future__ import annotations

import os
from collections.abc import Mapping

from cve_sentinel.errors import RuntimeSentinelError

SSH_KEY_ENV = "CVE_SENTINEL_SSH_KEY_FILE"
SSH_PASSPHRASE_ENV = "CVE_SENTINEL_SSH_KEY_PASSPHRASE"
WINRM_USER_ENV = "CVE_SENTINEL_WINRM_USER"
WINRM_PASSWORD_ENV = "CVE_SENTINEL_WINRM_PASSWORD"

_FORBIDDEN_PARAMS = ("password", "passphrase", "key", "key_file", "private_key", "secret", "token")
#: Case-insensitive substrings that mark a parameter name as credential-like.
_CREDENTIAL_SUBSTRINGS = ("secret", "password", "passwd", "passphrase", "token", "key", "credential")


def _is_credential_param(name: str) -> bool:
    lowered = name.lower()
    return lowered in _FORBIDDEN_PARAMS or any(s in lowered for s in _CREDENTIAL_SUBSTRINGS)


class RemoteScanError(RuntimeSentinelError):
    """Base for per-target remote failures; the engine records the target as failed."""


class ConnectionFailed(RemoteScanError):
    """Connection could not be established (including timeout) - Req 8.8."""


class HostKeyVerificationError(RemoteScanError):
    """SSH host key absent from known_hosts or mismatched - Req 8.7."""


class CredentialsError(RemoteScanError):
    """Credentials missing, or supplied through a forbidden channel."""


def reject_inline_secrets(params: Mapping[str, str]) -> None:
    for k in params:
        if _is_credential_param(k):
            raise CredentialsError(
                f"target parameter '{k}' is not allowed; supply credentials via the environment or SSH agent"
            )


def env(name: str, environ: Mapping[str, str] | None = None) -> str | None:
    value = (environ if environ is not None else os.environ).get(name)
    return value or None
