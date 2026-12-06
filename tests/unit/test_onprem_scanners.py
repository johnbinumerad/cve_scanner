"""Offline tests for Local, SSH and WinRM scanners (Req 8.1-8.9)."""
from __future__ import annotations

import json

import pytest

from cve_sentinel.config.model import ConfigModel
from cve_sentinel.errors import MissingExtraError, lazy_import
from cve_sentinel.model.inventory import Target
from cve_sentinel.scan.scanner import ScanContext
from cve_sentinel.scanners.hostinv import CommandResult, find_command, safe_globs
from cve_sentinel.scanners.local import LocalScanner
from cve_sentinel.scanners.remote import ConnectionFailed, CredentialsError, HostKeyVerificationError
from cve_sentinel.scanners.ssh_linux import SshLinuxScanner
from cve_sentinel.scanners.winrm_windows import WinRmScanner
from cve_sentinel.versioning.ast import AffectedAST


def make_ctx(globs=("libbrotlidec.so*",)) -> ScanContext:
    ctx = ScanContext(ast=AffectedAST(cve_id="CVE-2020-0001", nodes=[]), config=ConfigModel())
    object.__setattr__(ctx, "fingerprints", lambda kind: list(globs) if kind == "shared_lib" else [])
    return ctx


DPKG = "libbrotli1\t1.0.9-2\nbash\t5.1-6\n"
FIND = "/usr/lib/x86_64-linux-gnu/libbrotlidec.so.1.0.9\n"


def fake_runner(calls):
    def run(argv):
        calls.append(list(argv))
        if argv[0] == "dpkg-query":
            return CommandResult(DPKG)
        if argv[0] == "rpm":
            return CommandResult("", "rpm: not found", 127)
        if argv[0] == "find":
            return CommandResult(FIND, "", 1)
        return CommandResult("", "", 127)

    return run


def test_local_inventory_and_shared_libs():
    calls: list = []
    out = LocalScanner(fake_runner(calls)).scan(Target(id="l", kind="local"), make_ctx())
    assert out.status == "scanned"
    by = {i.name: i for i in out.items}
    assert by["bash"].purl == "pkg:deb/bash@5.1-6"
    lib = by["libbrotlidec.so.1.0.9"]
    assert lib.version == "1.0.9" and lib.location.endswith("libbrotlidec.so.1.0.9")
    find = next(c for c in calls if c[0] == "find")
    assert "libbrotlidec.so*" in find and "-delete" not in find


def test_local_reads_lockfiles_within_root(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n")
    t = Target(id="l", kind="local", params={"path": str(tmp_path)})
    out = LocalScanner(fake_runner([])).scan(t, make_ctx(()))
    assert any(i.name == "requests" and i.location.endswith("requirements.txt") for i in out.items)


def test_unsafe_glob_is_dropped():
    ok, warns = safe_globs(["libfoo.so*", "x; rm -rf /"])
    assert ok == ["libfoo.so*"] and len(warns) == 1
    assert find_command(["a*", "b*"]).count("-name") == 2


class FakeSsh:
    def __init__(self):
        self.commands, self.closed = [], False

    def exec(self, command):
        self.commands.append(command)
        if command.startswith("dpkg-query"):
            return CommandResult(DPKG)
        if command.startswith("find"):
            return CommandResult(FIND)
        return CommandResult("", "", 127)

    def close(self):
        self.closed = True


def test_ssh_scan_collects_read_only_and_closes():
    fake = FakeSsh()
    seen = {}

    def connector(host, port, user, timeout, known_hosts, environ):
        seen.update(host=host, port=port, timeout=timeout)
        return fake

    out = SshLinuxScanner(connector).scan(
        Target(id="h", kind="linux", params={"host": "h1", "user": "root"}), make_ctx()
    )
    assert out.status == "scanned" and seen == {"host": "h1", "port": 22, "timeout": 10.0}
    assert {i.name for i in out.items} >= {"bash", "libbrotlidec.so.1.0.9"}
    assert fake.closed
    assert all(c.split()[0] in {"dpkg-query", "rpm", "find"} for c in fake.commands)
    assert "'${Package}\t${Version}\n'" in fake.commands[0] or "${Package}" in fake.commands[0]


def test_ssh_host_key_refusal_reported():
    def connector(*a):
        raise HostKeyVerificationError("Server 'h1' not found in known_hosts")

    out = SshLinuxScanner(connector).scan(Target(id="h", kind="linux", params={"host": "h1"}), make_ctx())
    assert out.status == "failed" and "host key verification failed" in out.reason


def test_ssh_timeout_reported_as_failed_target():
    def connector(*a):
        raise ConnectionFailed("connection to h1:22 timed out after 10.0s")

    out = SshLinuxScanner(connector).scan(Target(id="h", kind="linux", params={"host": "h1"}), make_ctx())
    assert out.status == "failed" and "timed out" in out.reason


def test_inline_credentials_rejected():
    with pytest.raises(CredentialsError):
        SshLinuxScanner(lambda *a: FakeSsh()).scan(
            Target(id="h", kind="linux", params={"host": "h", "password": "x"}), make_ctx()
        )


def test_ssh_missing_host_param():
    out = SshLinuxScanner(lambda *a: FakeSsh()).scan(Target(id="h", kind="linux"), make_ctx())
    assert out.status == "failed"


class FakeWinRm:
    def __init__(self, stdout, rc=0):
        self.stdout, self.rc, self.scripts = stdout, rc, []

    def run_ps(self, script):
        self.scripts.append(script)
        return CommandResult(self.stdout, "", self.rc)


ENV = {"CVE_SENTINEL_WINRM_USER": "u", "CVE_SENTINEL_WINRM_PASSWORD": "p"}


def test_winrm_registry_inventory():
    fake = FakeWinRm(json.dumps([{"DisplayName": "7-Zip", "DisplayVersion": "23.01"},
                                 {"DisplayName": "NoVer", "DisplayVersion": None}]))
    got = {}

    def connector(host, port, scheme, auth, user, password, timeout):
        got.update(port=port, scheme=scheme, user=user, password=password)
        return fake

    out = WinRmScanner(connector, ENV).scan(Target(id="w", kind="windows", params={"host": "w1"}), make_ctx())
    assert out.status == "scanned"
    assert [(i.name, i.version) for i in out.items] == [("7-Zip", "23.01")]
    assert got["port"] == 5986 and got["scheme"] == "https"
    assert "Uninstall" in fake.scripts[0]
    assert not any(w in fake.scripts[0] for w in ("Remove-", "Set-", "New-", "Invoke-Expression"))


def test_winrm_single_object_output():
    fake = FakeWinRm(json.dumps({"DisplayName": "App", "DisplayVersion": "1.0"}))
    out = WinRmScanner(lambda *a: fake, ENV).scan(Target(id="w", kind="windows", params={"host": "w"}), make_ctx())
    assert len(out.items) == 1


def test_winrm_connection_failure_reported():
    def connector(*a):
        raise ConnectionFailed("timed out")

    out = WinRmScanner(connector, ENV).scan(Target(id="w", kind="windows", params={"host": "w"}), make_ctx())
    assert out.status == "failed" and "timed out" in out.reason


def test_winrm_credentials_only_from_env():
    with pytest.raises(CredentialsError):
        WinRmScanner(lambda *a: FakeWinRm("[]"), {}).scan(
            Target(id="w", kind="windows", params={"host": "w"}), make_ctx()
        )
    with pytest.raises(CredentialsError):
        WinRmScanner(lambda *a: FakeWinRm("[]"), ENV).scan(
            Target(id="w", kind="windows", params={"host": "w", "password": "x"}), make_ctx()
        )


def test_winrm_bad_output_fails_target():
    out = WinRmScanner(lambda *a: FakeWinRm("not json"), ENV).scan(
        Target(id="w", kind="windows", params={"host": "w"}), make_ctx()
    )
    assert out.status == "failed"


def test_lazy_import_missing_extra_hint():
    with pytest.raises(MissingExtraError) as ei:
        lazy_import("definitely_not_installed_pkg_xyz", "ssh")
    assert "cve-sentinel[ssh]" in str(ei.value)
