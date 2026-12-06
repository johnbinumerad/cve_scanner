"""Property test for path containment (Requirements 9.6, 10.6)."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from cve_sentinel.model.inventory import Target
from cve_sentinel.scan.scanner import ScanContext
from cve_sentinel.scanners.filesystem import FilesystemScanner
from cve_sentinel.scanners.paths import is_within
from cve_sentinel.versioning.ast import AffectedAST

_NAME = st.sampled_from(["a", "b", "c", "d"])
_SEG = st.one_of(_NAME, st.just(".."), st.just("."))
# link kinds: where the symlink points
_LINK = st.sampled_from(["out_dir", "out_file", "in_dir", "in_file", "abs_out", "rel_up", "loop"])


def _oracle(root: Path, cand: Path) -> bool:
    """Independent definition: realpath-based common-prefix check."""
    r = os.path.realpath(root)
    c = os.path.realpath(cand)
    return c == r or c.startswith(r + os.sep)


def _ctx() -> ScanContext:
    return ScanContext(ast=AffectedAST(cve_id="CVE-2020-0001", nodes=[]))


# Feature: cve-sentinel, Property 20: Path containment blocks escapes
# **Validates: Requirements 9.6, 10.6**
@settings(max_examples=60, deadline=None)
@given(
    candidates=st.lists(st.lists(_SEG, min_size=1, max_size=6), min_size=1, max_size=8),
    links=st.lists(st.tuples(_NAME, _LINK), max_size=4, unique_by=lambda t: t[0]),
)
def test_is_within_iff_resolved_inside_root(candidates, links):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp).resolve()
        root, outside = base / "root", base / "outside"
        for d in (root / "a" / "b", outside / "sub"):
            d.mkdir(parents=True)
        (outside / "f.txt").write_text("x")
        (root / "in.txt").write_text("x")
        # Symlinks live at root/<name>; names a/b may clash with real dirs -> skip then.
        for name, kind in links:
            lp = root / name
            if lp.exists() or lp.is_symlink():
                continue
            target = {
                "out_dir": outside,
                "out_file": outside / "f.txt",
                "in_dir": root / "a",
                "in_file": root / "in.txt",
                "abs_out": outside / "sub",
                "rel_up": Path(".."),
                "loop": lp,
            }[kind]
            os.symlink(target, lp)

        for segs in candidates:
            cand = root.joinpath(*segs)
            assert is_within(root, cand) == _oracle(root, cand), (segs, links)
            # Also with the candidate expressed as a string / relative-to-root forms
            assert is_within(str(root), str(cand)) == _oracle(root, cand)

        # Known fixed cases
        assert is_within(root, root)
        assert is_within(root, root / "a" / "b")
        assert not is_within(root, outside)
        assert not is_within(root, root / ".." / "outside" / "f.txt")
        assert not is_within(root, base)
        # sibling with a shared name prefix must not count as inside
        sib = base / "root-evil"
        sib.mkdir()
        assert not is_within(root, sib)


# Feature: cve-sentinel, Property 20: Path containment blocks escapes
# **Validates: Requirements 9.6, 10.6**
@settings(max_examples=40, deadline=None)
@given(
    links=st.lists(
        st.tuples(st.sampled_from(["a", "b", "c", "requirements-x.txt", "requirements-y.txt"]), _LINK),
        max_size=5,
        unique_by=lambda t: t[0],
    ),
)
def test_filesystem_scanner_never_reads_outside_root(links):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp).resolve()
        root, outside = base / "root", base / "outside"
        root.mkdir()
        outside.mkdir()
        (outside / "requirements.txt").write_text("outsidepkg==9.9.9\n")
        (outside / "requirements-o.txt").write_text("outsidepkg==9.9.9\n")
        (root / "requirements.txt").write_text("insidepkg==1.0.0\n")
        (root / "d").mkdir()
        (root / "d" / "requirements.txt").write_text("insidepkg2==2.0.0\n")

        for name, kind in links:
            lp = root / name
            if lp.exists() or lp.is_symlink():
                continue
            target = {
                "out_dir": outside,
                "out_file": outside / "requirements-o.txt",
                "in_dir": root / "d",
                "in_file": root / "requirements.txt",
                "abs_out": outside / "requirements.txt",
                "rel_up": Path("..") / "outside",
                "loop": lp,
            }[kind]
            os.symlink(target, lp)

        out = FilesystemScanner().scan(
            Target(id="t", kind="path", params={"path": str(root)}), _ctx()
        )
        assert out.status == "scanned"
        names = {i.name for i in out.items}
        assert "outsidepkg" not in names, (links, names)
        assert {"insidepkg", "insidepkg2"} <= names
        for i in out.items:
            assert _oracle(root, Path(i.location)), i.location
        for p in FilesystemScanner.discover(root):
            assert _oracle(root, p), p
