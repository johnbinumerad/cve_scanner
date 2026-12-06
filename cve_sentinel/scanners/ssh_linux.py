"""SshLinuxScanner: read-only inventory of Linux hosts over SSH (Req 8.1, 8.4, 8.6-8.9)."""
from __future__ import annotations

import socket
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Protocol

from cve_sentinel.errors import lazy_import
from cve_sentinel.model.inventory import Target
from cve_sentinel.scan.scanner import ScanContext, ScanOutcome
from cve_sentinel.scanners.hostinv import CommandResult, collect_linux_inventory, quote_argv
from cve_sentinel.scanners.remote import (
    SSH_KEY_ENV,
    SSH_PASSPHRASE_ENV,
    ConnectionFailed,
    HostKeyVerificationError,
    env,
    reject_inline_secrets,
)


class SshTransport(Protocol):
    def exec(self, command: str) -> CommandResult: ...
    def close(self) -> None: ...


#: (host, port, username, timeout_s, known_hosts, environ) -> transport.
#: Must raise HostKeyVerificationError / ConnectionFailed on failure.
SshConnector = Callable[..., SshTransport]


class _ParamikoTransport:
    def __init__(self, client, timeout_s: float) -> None:
        self._client, self._timeout = client, timeout_s

    def exec(self, command: str) -> CommandResult:
        _, out, err = self._client.exec_command(command, timeout=self._timeout)
        stdout = out.read().decode("utf-8", errors="replace")
        stderr = err.read().decode("utf-8", errors="replace")
        return CommandResult(stdout, stderr, out.channel.recv_exit_status())

    def close(self) -> None:
        self._client.close()


def paramiko_connector(host: str, port: int, username: str | None, timeout_s: float,
                       known_hosts: Path | None, environ: Mapping[str, str] | None = None) -> SshTransport:
    """Connect with agent/key auth; unknown host keys are rejected (RejectPolicy)."""
    paramiko = lazy_import("paramiko", "ssh")
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    if known_hosts is not None:
        client.load_host_keys(str(known_hosts))
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    key_file = env(SSH_KEY_ENV, environ)
    try:
        client.connect(
            host, port=port, username=username,
            key_filename=key_file, passphrase=env(SSH_PASSPHRASE_ENV, environ),
            allow_agent=True, look_for_keys=key_file is None,
            timeout=timeout_s, banner_timeout=timeout_s, auth_timeout=timeout_s,
        )
    except paramiko.BadHostKeyException as exc:
        raise HostKeyVerificationError(f"host key verification failed for {host}: {exc}") from exc
    except paramiko.AuthenticationException as exc:
        raise ConnectionFailed(f"authentication failed for {host}: {exc}") from exc
    except (socket.timeout, TimeoutError) as exc:
        raise ConnectionFailed(f"connection to {host}:{port} timed out after {timeout_s}s") from exc
    except paramiko.SSHException as exc:
        if "known_hosts" in str(exc) or "host key" in str(exc).lower():
            raise HostKeyVerificationError(f"host key verification failed for {host}: {exc}") from exc
        raise ConnectionFailed(f"SSH error connecting to {host}: {exc}") from exc
    except OSError as exc:
        raise ConnectionFailed(f"cannot connect to {host}:{port}: {exc}") from exc
    return _ParamikoTransport(client, timeout_s)


class SshLinuxScanner:
    """Target kind ``linux``; ``params``: ``host`` (required), optional ``port``, ``user``."""

    kind = "linux"

    def __init__(self, connector: SshConnector | None = None,
                 environ: Mapping[str, str] | None = None) -> None:
        self._connector = connector or paramiko_connector
        self._environ = environ

    def scan(self, target: Target, ctx: ScanContext) -> ScanOutcome:
        p = target.params
        reject_inline_secrets(p)
        host = p.get("host")
        if not host:
            return ScanOutcome(status="failed", reason="missing 'host' parameter")
        try:
            port = int(p.get("port", "22"))
        except ValueError:
            return ScanOutcome(status="failed", reason=f"invalid port: {p.get('port')!r}")
        scan_cfg = ctx.config.scan
        try:
            transport = self._connector(host, port, p.get("user"), scan_cfg.connect_timeout_s,
                                        scan_cfg.ssh_known_hosts, self._environ)
        except HostKeyVerificationError as exc:
            return ScanOutcome(status="failed", reason=f"host key verification failed: {exc}")
        except ConnectionFailed as exc:
            return ScanOutcome(status="failed", reason=f"connection failed: {exc}")
        try:
            def run(argv: Sequence[str]) -> CommandResult:
                return transport.exec(quote_argv(argv))

            items, warnings = collect_linux_inventory(run, ctx.fingerprints("shared_lib"))
        finally:
            transport.close()
        return ScanOutcome(status="scanned", items=items, warnings=warnings)
