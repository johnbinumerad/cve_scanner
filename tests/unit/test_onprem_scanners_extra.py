"""Gap-filling unit tests for on-prem scanners (Req 8.7, 8.8, 8.9, 9.3, 9.5, 9.6, 10.5, 10.6)."""
from __future__ import annotations

import json
import socket
import types

import pytest

from cve_sentinel.config import ConfigError, reject_secrets
from cve_sentinel.config.model import ConfigModel
from cve_sentinel.model.inventory import Target
from cve_sentinel.scan.scanner import ScanContext
from cve_sentinel.scanners import ssh_linux
from cve_sentinel.scanners.filesystem import FilesystemScanner
from cve_sentinel.scanners.hostinv import CommandResult, collect_linux_inventory, quote_argv
from cve_sentinel.scanners.image import ImageScanner, docker_daemon_fetcher
from cve_sentinel.scanners.lockfiles import LockfileParseError
from cve_sentinel.scanners.remote import ConnectionFailed, CredentialsError, HostKeyVerificationError
from cve_sentinel.scanners.sbom import parse_sbom
from cve_sentinel.scanners.ssh_linux import SshLinuxScanner, paramiko_connector
from cve_sentinel.scanners.winrm_windows import WinRmScanner
from cve_sentinel.versioning.ast import AffectedAST

from tests.unit.test_image_scanner import DPKG, docker_save, tar_bytes


def make_ctx(globs=("libz.so*",)) -> ScanContext:
    ctx = ScanContext(ast=AffectedAST(cve_id="CVE-2020-0001", nodes=[]), config=ConfigModel())
    object.__setattr__(ctx, "fingerprints", lambda kind: list(globs) if kind == "shared_lib" else [])
    return ctx


# --------------------------------------------------------------------------- SSH host key / timeout (8.7, 8.8)
class _FakeParamiko:
    """Minimal stand-in for the paramiko module; connect raises ``exc``."""

    class SSHException(Exception):
        pass

    class BadHostKeyException(SSHException):
        pass

    class AuthenticationException(SSHException):
        pass

    class RejectPolicy:
        pass

    def __init__(self, exc):
        outer = self
        outer.policy = None
        outer.connect_kwargs = None

        class Client:
            def load_system_host_keys(self):
                pass

            def load_host_keys(self, path):
                outer.loaded = path

            def set_missing_host_key_policy(self, p):
                outer.policy = p

            def connect(self, host, **kw):
                outer.connect_kwargs = kw
                raise exc

            def close(self):
                pass

        self.SSHClient = Client


def _connect_with(monkeypatch, exc, **kw):
    fake = _FakeParamiko(exc)
    monkeypatch.setattr(ssh_linux, "lazy_import", lambda name, extra: fake)
    return fake, lambda: paramiko_connector("h1", 22, "u", 5.0, kw.get("known_hosts"), {})


def test_unknown_host_key_refused_with_reject_policy(monkeypatch, tmp_path):
    # paramiko's RejectPolicy raises SSHException mentioning known_hosts
    fake, call = _connect_with(
        monkeypatch, _FakeParamiko.SSHException("Server 'h1' not found in known_hosts"),
        known_hosts=tmp_path / "kh",
    )
    with pytest.raises(HostKeyVerificationError):
        call()
    assert isinstance(fake.policy, _FakeParamiko.RejectPolicy)  # never AutoAdd/Warning
    assert fake.loaded == str(tmp_path / "kh")


def test_mismatched_host_key_refused(monkeypatch):
    _, call = _connect_with(monkeypatch, _FakeParamiko.BadHostKeyException("changed"))
    with pytest.raises(HostKeyVerificationError):
        call()


@pytest.mark.parametrize("exc", [socket.timeout("t"), TimeoutError("t")])
def test_ssh_timeout_is_connection_failed(monkeypatch, exc):
    fake, call = _connect_with(monkeypatch, exc)
    with pytest.raises(ConnectionFailed, match="timed out"):
        call()
    assert fake.connect_kwargs["timeout"] == 5.0


def test_ssh_other_connection_errors_are_connection_failed(monkeypatch):
    for exc in (OSError("refused"), _FakeParamiko.AuthenticationException("bad"),
                _FakeParamiko.SSHException("protocol")):
        _, call = _connect_with(monkeypatch, exc)
        with pytest.raises(ConnectionFailed):
            call()


def test_ssh_scanner_passes_configured_timeout_and_known_hosts(tmp_path):
    seen = {}

    def connector(host, port, user, timeout, known_hosts, environ):
        seen.update(timeout=timeout, known_hosts=known_hosts, port=port)
        raise ConnectionFailed("nope")

    ctx = make_ctx()
    scan_cfg = ctx.config.scan.model_copy(update={"connect_timeout_s": 3.5, "ssh_known_hosts": tmp_path / "kh"})
    object.__setattr__(ctx, "config", ctx.config.model_copy(update={"scan": scan_cfg}))
    out = SshLinuxScanner(connector).scan(
        Target(id="h", kind="linux", params={"host": "h", "port": "2222"}), ctx)
    assert out.status == "failed" and out.reason.startswith("connection failed")
    assert seen == {"timeout": 3.5, "known_hosts": tmp_path / "kh", "port": 2222}


def test_ssh_invalid_port_fails():
    out = SshLinuxScanner(lambda *a: None).scan(
        Target(id="h", kind="linux", params={"host": "h", "port": "abc"}), make_ctx())
    assert out.status == "failed" and "invalid port" in out.reason


def test_ssh_transport_closed_even_if_collection_fails(monkeypatch):
    class T:
        closed = False

        def exec(self, c):
            raise RuntimeError("boom")

        def close(self):
            T.closed = True

    with pytest.raises(RuntimeError):
        SshLinuxScanner(lambda *a: T()).scan(Target(id="h", kind="linux", params={"host": "h"}), make_ctx())
    assert T.closed


# --------------------------------------------------------------------------- credentials (8.1, 8.2)
@pytest.mark.parametrize("key", ["password", "Passphrase", "key", "key_file", "private_key", "secret", "token"])
def test_ssh_and_winrm_reject_each_inline_secret_param(key):
    with pytest.raises(CredentialsError):
        SshLinuxScanner(lambda *a: None).scan(
            Target(id="h", kind="linux", params={"host": "h", key: "x"}), make_ctx())
    with pytest.raises(CredentialsError):
        WinRmScanner(lambda *a: None, {"CVE_SENTINEL_WINRM_USER": "u", "CVE_SENTINEL_WINRM_PASSWORD": "p"}).scan(
            Target(id="w", kind="windows", params={"host": "w", key: "x"}), make_ctx())


def test_credentials_never_read_from_config_model():
    fields = set(ConfigModel.model_fields) | set(type(ConfigModel().scan).model_fields)
    assert not any(any(s in f.lower() for s in ("password", "passphrase", "secret", "token", "private_key"))
                   for f in fields)
    with pytest.raises(ConfigError):
        reject_secrets({"scan": {"winrm_password": "x"}})


def test_winrm_password_only_from_environ_not_params():
    got = {}

    def connector(host, port, scheme, auth, user, password, timeout):
        got.update(user=user, password=password, timeout=timeout)
        return types.SimpleNamespace(run_ps=lambda s: CommandResult("[]"))

    env = {"CVE_SENTINEL_WINRM_USER": "svc", "CVE_SENTINEL_WINRM_PASSWORD": "from-env"}
    WinRmScanner(connector, env).scan(Target(id="w", kind="windows", params={"host": "w"}), make_ctx())
    assert got == {"user": "svc", "password": "from-env", "timeout": 10.0}


def test_winrm_missing_user_only_raises():
    with pytest.raises(CredentialsError):
        WinRmScanner(lambda *a: None, {"CVE_SENTINEL_WINRM_PASSWORD": "p"}).scan(
            Target(id="w", kind="windows", params={"host": "w"}), make_ctx())


def test_winrm_invalid_scheme_and_port_and_nonzero_rc():
    env = {"CVE_SENTINEL_WINRM_USER": "u", "CVE_SENTINEL_WINRM_PASSWORD": "p"}
    mk = lambda **p: Target(id="w", kind="windows", params={"host": "w", **p})  # noqa: E731
    sc = WinRmScanner(lambda *a: types.SimpleNamespace(run_ps=lambda s: CommandResult("", "err", 1)), env)
    assert "invalid scheme" in sc.scan(mk(scheme="ftp"), make_ctx()).reason
    assert "invalid port" in sc.scan(mk(port="x"), make_ctx()).reason
    assert "registry query failed" in sc.scan(mk(), make_ctx()).reason


def test_winrm_sdk_timeout_error_reported_failed():
    class ReadTimeout(Exception):
        pass

    ReadTimeout.__module__ = "requests.exceptions"

    def connector(*a):
        raise ReadTimeout("read timed out")

    env = {"CVE_SENTINEL_WINRM_USER": "u", "CVE_SENTINEL_WINRM_PASSWORD": "p"}
    out = WinRmScanner(connector, env).scan(Target(id="w", kind="windows", params={"host": "w"}), make_ctx())
    assert out.status == "failed" and "timed out" in out.reason


def test_winrm_unexpected_error_propagates():
    env = {"CVE_SENTINEL_WINRM_USER": "u", "CVE_SENTINEL_WINRM_PASSWORD": "p"}

    def connector(*a):
        raise ValueError("bug")

    with pytest.raises(ValueError):
        WinRmScanner(connector, env).scan(Target(id="w", kind="windows", params={"host": "w"}), make_ctx())


# --------------------------------------------------------------------------- read-only commands (8.9)
_MUTATING = {"rm", "mv", "cp", "chmod", "chown", "kill", "dd", "tee", "sh", "bash", "apt", "apt-get", "yum",
             "dnf", "rpm-e", "pip-install"}
_MUTATING_FLAGS = {"-delete", "-exec", "-execdir", "-ok", "-fprint", "-fprintf", "-fls", "-i", "-e", "-U",
                   "--erase", "--install", "--upgrade", "install", "uninstall"}


def test_collect_linux_inventory_only_issues_read_only_argv():
    calls = []

    def run(argv):
        calls.append(list(argv))
        return CommandResult("", "", 127)

    collect_linux_inventory(run, ["libz.so*", "bad;glob"], include_pip=True)
    assert calls
    assert {c[0] for c in calls} <= {"dpkg-query", "rpm", "find", "python3"}
    for c in calls:
        assert not (set(c) & _MUTATING_FLAGS), c
    pip = next(c for c in calls if c[0] == "python3")
    assert pip[1:4] == ["-m", "pip", "list"]
    rpm = next(c for c in calls if c[0] == "rpm")
    assert "-qa" in rpm


def test_remote_commands_are_shell_quoted():
    cmd = quote_argv(["find", "/lib", "-name", "a b;rm -rf /"])
    assert "'a b;rm -rf /'" in cmd


def test_windows_script_is_read_only():
    from cve_sentinel.scanners.hostinv import WINDOWS_UNINSTALL_PS

    for verb in ("Remove-", "Set-", "New-", "Invoke-", "Start-", "Stop-", "Restart-", "Add-", "Out-File", ">"):
        assert verb not in WINDOWS_UNINSTALL_PS


# --------------------------------------------------------------------------- image: no container start (10.5), daemon (10.3)
def test_daemon_fetcher_only_uses_docker_save(tmp_path):
    calls = []

    def run(argv):
        calls.append(list(argv))
        return CommandResult("")

    out = docker_daemon_fetcher(run, tmp_path)("x:1")
    assert out == tmp_path / "image.tar"
    assert calls == [["docker", "save", "-o", str(tmp_path / "image.tar"), "x:1"]]
    assert not ({"run", "start", "create", "exec"} & set(calls[0]))


def test_daemon_fetcher_failure_raises_connection_failed(tmp_path):
    f = docker_daemon_fetcher(lambda argv: CommandResult("", "Cannot connect to the Docker daemon", 1), tmp_path)
    with pytest.raises(ConnectionFailed, match="Cannot connect"):
        f("x:1")


def test_image_scan_never_spawns_processes(tmp_path, monkeypatch):
    import subprocess

    def boom(*a, **k):
        raise AssertionError("scanner must not spawn processes for a tarball")

    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)
    docker_save(tmp_path / "i.tar", [tar_bytes([("var/lib/dpkg/status", DPKG.encode())])])
    out = ImageScanner().scan(Target(id="i", kind="image", params={"path": str(tmp_path / "i.tar")}), make_ctx(()))
    assert out.status == "scanned" and {i.name for i in out.items} == {"bash"}


def test_daemon_ref_scan_issues_only_save(tmp_path):
    src = tmp_path / "src.tar"
    docker_save(src, [tar_bytes([("var/lib/dpkg/status", DPKG.encode())])])
    calls = []

    def run(argv):
        calls.append(list(argv))
        return CommandResult("")

    def fetch(ref):
        docker_daemon_fetcher(run, tmp_path)(ref)
        return src

    out = ImageScanner(daemon_fetcher=fetch).scan(Target(id="i", kind="image", params={"ref": "x:1"}), make_ctx(()))
    assert out.status == "scanned" and len(calls) == 1 and calls[0][:2] == ["docker", "save"]


# --------------------------------------------------------------------------- image: tar traversal (10.6)
def test_traversal_entries_never_written_or_inventoried(tmp_path):
    layer = tar_bytes([
        ("../../var/lib/dpkg/status", DPKG.encode()),   # would be a package DB if it were honoured
        ("app/../../requirements.txt", b"evil==1.0\n"),
        ("ok/requirements.txt", b"good==1.0\n"),
    ])
    docker_save(tmp_path / "i.tar", [layer])
    before = set(tmp_path.parent.rglob("requirements.txt"))
    out = ImageScanner().scan(Target(id="i", kind="image", params={"path": str(tmp_path / "i.tar")}), make_ctx(()))
    assert out.status == "scanned"
    assert {i.name for i in out.items} == {"good"}
    assert sum("escaping extraction directory" in w for w in out.warnings) == 2
    assert set(tmp_path.parent.rglob("requirements.txt")) == before


def test_internal_relative_symlink_not_warned_and_not_followed(tmp_path):
    layer = tar_bytes([
        ("app/ok", ("symlink", "../lib/x")),          # stays inside rootfs: no warning
        ("etc/shadow", ("symlink", "/etc/passwd")),   # absolute: root-relative, no warning
        ("var/lib/dpkg/status", DPKG.encode()),
    ])
    docker_save(tmp_path / "i.tar", [layer])
    out = ImageScanner().scan(Target(id="i", kind="image", params={"path": str(tmp_path / "i.tar")}), make_ctx(()))
    assert out.status == "scanned" and out.warnings == []


# --------------------------------------------------------------------------- lockfiles / SBOM (9.2-9.5)
def test_malformed_lockfiles_reported_and_scan_continues(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "package-lock.json").write_text("{bad")
    (tmp_path / "poetry.lock").write_text("[[package")
    (tmp_path / "x.deps.json").write_text("{}")
    (tmp_path / "requirements.txt").write_text("good==1.0\n")
    out = FilesystemScanner().scan(Target(id="t", kind="path", params={"path": str(tmp_path)}),
                                   ScanContext(ast=AffectedAST(cve_id="CVE-2020-0001", nodes=[])))
    assert out.status == "scanned"
    assert [i.name for i in out.items] == ["good"]
    bad = [w for w in out.warnings if w.startswith("parse error:")]
    assert len(bad) == 3
    for name in ("package-lock.json", "poetry.lock", "x.deps.json"):
        assert any(name in w for w in bad)


def test_unreadable_lockfile_warns_and_continues(tmp_path):
    (tmp_path / "requirements.txt").write_bytes(b"good==1.0\n")
    d = tmp_path / "sub"
    d.mkdir()
    (d / "yarn.lock").mkdir()  # directory with a lockfile name -> OSError on read
    out = FilesystemScanner().scan(Target(id="t", kind="path", params={"path": str(tmp_path)}),
                                   ScanContext(ast=AffectedAST(cve_id="CVE-2020-0001", nodes=[])))
    assert [i.name for i in out.items] == ["good"]


def test_malformed_sbom_input_warns_not_fails(tmp_path):
    bad = tmp_path / "bom.json"
    bad.write_text("{not json")
    out = FilesystemScanner().scan(Target(id="t", kind="path", params={"sbom": str(bad)}),
                                   ScanContext(ast=AffectedAST(cve_id="CVE-2020-0001", nodes=[])))
    assert out.status == "scanned" and out.items == []
    assert any("parse error" in w and "bom.json" in w for w in out.warnings)


@pytest.mark.parametrize("doc", [
    "[]",
    json.dumps({"bomFormat": "CycloneDX", "components": "x"}),
    json.dumps({"bomFormat": "CycloneDX", "components": [1]}),
    json.dumps({"spdxVersion": "SPDX-2.3", "packages": {}}),
    json.dumps({"spdxVersion": "SPDX-2.3", "packages": ["x"]}),
])
def test_sbom_malformed_shapes_raise(doc):
    with pytest.raises(LockfileParseError):
        parse_sbom(doc, "b.json")


def test_cyclonedx_group_and_empty_components():
    doc = json.dumps({"bomFormat": "CycloneDX", "components": [{"group": "org.x", "name": "lib", "version": "1"}]})
    assert [i.name for i in parse_sbom(doc, "b")] == ["org.x/lib"]
    assert parse_sbom(json.dumps({"bomFormat": "CycloneDX"}), "b") == []


def test_filesystem_single_file_root_and_sbom_plus_path(tmp_path):
    f = tmp_path / "requirements.txt"
    f.write_text("a==1\n")
    scan = lambda p: FilesystemScanner().scan(  # noqa: E731
        Target(id="t", kind="path", params=p), ScanContext(ast=AffectedAST(cve_id="CVE-2020-0001", nodes=[])))
    assert [i.location for i in scan({"path": str(f)}).items] == [str(f)]
    bom = tmp_path / "bom.json"
    bom.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [{"name": "x", "version": "1"}]}))
    assert sorted(i.name for i in scan({"path": str(f), "sbom": str(bom)}).items) == ["a", "x"]


def test_local_scanner_malformed_lockfile_does_not_fail_scan(tmp_path):
    (tmp_path / "package-lock.json").write_text("{bad")
    (tmp_path / "requirements.txt").write_text("ok==1.0\n")
    out = __import__("cve_sentinel.scanners.local", fromlist=["LocalScanner"]).LocalScanner(
        lambda argv: CommandResult("", "", 127)
    ).scan(Target(id="l", kind="local", params={"path": str(tmp_path)}), make_ctx(()))
    assert out.status == "scanned" and [i.name for i in out.items] == ["ok"]
    assert any("parse error" in w for w in out.warnings)


def test_local_scanner_missing_path_fails():
    from cve_sentinel.scanners.local import LocalScanner

    out = LocalScanner(lambda argv: CommandResult("", "", 127)).scan(
        Target(id="l", kind="local", params={"path": "/definitely/not/here"}), make_ctx(()))
    assert out.status == "failed"
