"""Cross-process advisory lock for the memory files.

Two runs finishing at once both read MEMORY.md, derive their own update and write it back; without a
lock the second write silently discards the first run's lessons. The lock serialises the whole
read-modify-write, and is re-entrant within one thread so a caller can hold it across several
manager calls.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from harness.errors import ConfigError

try:  # pragma: no cover - platform split
    import msvcrt

    _WINDOWS = True
except ImportError:  # pragma: no cover
    import fcntl

    _WINDOWS = False

_held = threading.local()


def _try_lock(handle) -> None:  # type: ignore[no-untyped-def]
    handle.seek(0)
    if _WINDOWS:
        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined]
    else:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)  # type: ignore[attr-defined]


def _unlock(handle) -> None:  # type: ignore[no-untyped-def]
    handle.seek(0)
    if _WINDOWS:
        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined]
    else:
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)  # type: ignore[attr-defined]


@contextmanager
def file_lock(path: Path, *, timeout: float = 30.0) -> Iterator[None]:
    """Hold an exclusive lock on `path` (created if absent) for the duration of the block."""
    key = os.path.abspath(path)
    depth = getattr(_held, "depth", None)
    if depth is None:
        depth = _held.depth = {}
    if depth.get(key, 0) > 0:
        depth[key] += 1
        try:
            yield
        finally:
            depth[key] -= 1
        return
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    handle = open(path, "a+b")  # noqa: SIM115 - closed in the finally below
    try:
        deadline = time.monotonic() + timeout
        while True:
            try:
                _try_lock(handle)
                break
            except OSError as exc:
                if time.monotonic() >= deadline:
                    raise ConfigError(f"could not lock {path} within {timeout:.0f}s") from exc
                time.sleep(0.05)
        depth[key] = 1
        try:
            yield
        finally:
            depth[key] = 0
            _unlock(handle)
    finally:
        handle.close()
