"""WinRmScanner: read-only inventory of Windows hosts over WinRM (Req 8.2, 8.5, 8.8, 8.9)."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Protocol

from cve_sentinel.errors import lazy_import
from cve_sentinel.model.inventory import Target
from cve_sentinel.scan.scanner import ScanContext, ScanOutcome
from cve_sentinel.scanners.hostinv import (
    WINDOWS_UNINSTALL_PS,
    CommandResult,
    parse_windows_uninstall,
)
from cve_sentinel.scanners.remote import (
    WINRM_PASSWORD_ENV,
    WINRM_USER_ENV,
    ConnectionFailed,
    CredentialsError,
    env,
    reject_inline_secrets,
)


class WinRmTransport(Protocol):
    def run_ps(self, script: str) -> CommandResult: ...


#: (host, port, scheme, auth, user, password, timeout_s) -> transport.
WinRmConnector = Callable[..., WinRmTransport]


class _PywinrmTransport:
    def __init__(self, session) -> None:
        self._session = session

    def run_ps(self, script: str) -> CommandResult:
        r = self._session.run_ps(script)
        return CommandResult(r.std_out.decode("utf-8", errors="replace"),
                             r.std_err.decode("utf-8", errors="replace"), r.status_code)


def pywinrm_connector(host: str, port: int, scheme: str, auth: str, user: str,
                      password: str, timeout_s: float) -> WinRmTransport:
    winrm = lazy_import("winrm", "winrm")
    session = winrm.Session(
        f"{scheme}://{host}:{port}/wsman", auth=(user, password), transport=auth,
        operation_timeout_sec=int(timeout_s), read_timeout_sec=int(timeout_s) + 10,
    )
    return _PywinrmTransport(session)


class WinRmScanner:
    """Target kind ``windows``; ``params``: ``host`` (required), optional ``port``, ``scheme``, ``auth``."""

    kind = "windows"

    def __init__(self, connector: WinRmConnector | None = None,
                 environ: Mapping[str, str] | None = None) -> None:
        self._connector = connector or pywinrm_connector
        self._environ = environ

    def scan(self, target: Target, ctx: ScanContext) -> ScanOutcome:
        p = target.params
        reject_inline_secrets(p)
        host = p.get("host")
        if not host:
            return ScanOutcome(status="failed", reason="missing 'host' parameter")
        user, password = env(WINRM_USER_ENV, self._environ), env(WINRM_PASSWORD_ENV, self._environ)
        if not user or not password:
            raise CredentialsError(f"set {WINRM_USER_ENV} and {WINRM_PASSWORD_ENV} in the environment")
        scheme = p.get("scheme", "https")
        if scheme not in ("http", "https"):
            return ScanOutcome(status="failed", reason=f"invalid scheme: {scheme!r}")
        try:
            port = int(p.get("port", "5986" if scheme == "https" else "5985"))
        except ValueError:
            return ScanOutcome(status="failed", reason=f"invalid port: {p.get('port')!r}")
        timeout = ctx.config.scan.connect_timeout_s
        try:
            transport = self._connector(host, port, scheme, p.get("auth", "ntlm"), user, password, timeout)
            res = transport.run_ps(WINDOWS_UNINSTALL_PS)
        except ConnectionFailed as exc:
            return ScanOutcome(status="failed", reason=f"connection failed: {exc}")
        except Exception as exc:  # noqa: BLE001 - SDK transport/timeout errors vary by version
            if type(exc).__module__.split(".")[0] in ("winrm", "requests", "urllib3", "requests_ntlm"):
                return ScanOutcome(status="failed", reason=f"connection failed: {type(exc).__name__}: {exc}")
            raise
        if res.returncode != 0:
            return ScanOutcome(status="failed", reason=f"registry query failed (rc={res.returncode})")
        try:
            items = parse_windows_uninstall(res.stdout)
        except ValueError as exc:
            return ScanOutcome(status="failed", reason=f"unparseable registry output: {exc}")
        return ScanOutcome(status="scanned", items=items)
