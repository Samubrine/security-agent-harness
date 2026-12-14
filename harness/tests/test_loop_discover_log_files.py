"""Unit tests for InvestigationLoop._discover_log_files (rotated/compressed log handling)."""

from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace

from harness.runtime.loop import InvestigationLoop


def _discover(root: Path, log_files: tuple[str, ...]) -> tuple[str, ...]:
    loop = object.__new__(InvestigationLoop)
    loop.log_root = root
    loop.log_files = log_files
    return loop._discover_log_files(SimpleNamespace(resource=f"fs:{root}"))


def test_plain_dated_log_beats_gz_sibling(tmp_path: Path) -> None:
    (tmp_path / "access.log.2026-12-13").write_text("x\n", encoding="utf-8")
    (tmp_path / "access.log.2026-12-13.gz").write_bytes(b"\x1f\x8b")
    assert _discover(tmp_path, ("access.log",)) == ("access.log.2026-12-13",)


def test_only_compressed_siblings_are_not_selected(tmp_path: Path) -> None:
    (tmp_path / "access.log.1.gz").write_bytes(b"\x1f\x8b")
    assert _discover(tmp_path, ("access.log",)) == ("access.log",)


def test_newest_dated_log_chosen_by_date_not_string_order(tmp_path: Path) -> None:
    older = tmp_path / "access.log.2026-12-09"
    newer = tmp_path / "access.log.2026-12-10"
    older.write_text("a\n", encoding="utf-8")
    newer.write_text("b\n", encoding="utf-8")
    os.utime(newer, (1, 1))  # mtime must not override the date in the name
    assert _discover(tmp_path, ("access.log",)) == ("access.log.2026-12-10",)


def test_glob_metacharacters_in_name_are_literal(tmp_path: Path) -> None:
    (tmp_path / "a[1].log.2026-12-13").write_text("x\n", encoding="utf-8")
    (tmp_path / "a1.log.2026-12-14").write_text("y\n", encoding="utf-8")
    assert _discover(tmp_path, ("a[1].log",)) == ("a[1].log.2026-12-13",)
    (tmp_path / "q1.log.2026-12-13").write_text("z\n", encoding="utf-8")
    assert _discover(tmp_path, ("q?.log",)) == ("q?.log",)


def test_directory_fallback_skips_compressed_files(tmp_path: Path) -> None:
    (tmp_path / "access.log").write_text("x\n", encoding="utf-8")
    (tmp_path / "access.log.1.gz").write_bytes(b"\x1f\x8b")
    (tmp_path / "access.log.2026-12-13.gz").write_bytes(b"\x1f\x8b")
    (tmp_path / "old.log.bz2").write_bytes(b"BZ")
    (tmp_path / "notes.txt").write_text("n\n", encoding="utf-8")
    assert _discover(tmp_path, ()) == ("access.log", "notes.txt")
