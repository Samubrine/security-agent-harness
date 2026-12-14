"""Stage 2: collectors and the bounded queue (design 10, section 3.2).

* ``FileTailer``           follows a log file with a saved cursor (file identity + offset + head
                           fingerprint) and handles truncation and logrotate-style rotation. A
                           glob in the file name (``access.log.*``) follows the newest match, for
                           writers that rotate by date (Juice Shop's ``access.log.YYYY-MM-DD``).
* ``DockerLogCollector``   polls ``docker logs --timestamps --since <cursor>`` for one container
                           (DVWA, Juice Shop, user containers) with a nanosecond cursor.
* ``DockerPsSnapshotter``  diffs running containers  -> container_started / container_stopped.
* ``ListenPortSnapshotter`` diffs listening TCP ports -> port_opened / port_closed.
* ``BoundedQueue``         decouples collectors from the pipeline; on overflow it drops **and
                           counts**, and the pipeline turns the count into an evidence gap.

Collectors only read. Subprocesses are argv lists (never a shell) with timeouts.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import queue
import shutil
import subprocess
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Protocol

from harness.siem.events import RawRecord
from harness.siem.normalize import docker_ts_ns

#: Bytes of the file head hashed into the cursor, so a file replaced in place (same inode reused,
#: or no inode on the platform) is recognised as a different file.
FINGERPRINT_BYTES = 256
#: Upper bound on one read, so a huge backlog is consumed in slices rather than one allocation.
READ_CHUNK = 1 << 20
#: A file-source name containing any of these follows the newest match.
_GLOB_CHARS = frozenset("*?[")
#: A line longer than this without a newline is emitted as-is rather than buffered forever.
MAX_PARTIAL = 64 * 1024


class Collector(Protocol):
    """``poll`` advances the collector's in-memory position past what it returns. The caller
    takes ``position()`` before polling and ``rewind``s to it (or to the position just after the
    last record it managed to queue) so a full queue never skips records."""

    source_id: str

    def poll(self) -> list[RawRecord]: ...

    def position(self) -> Any: ...

    def rewind(self, position: Any) -> None: ...


# --------------------------------------------------------------------------- bounded queue
class BoundedQueue:
    """``queue.Queue`` with a hard size and an overflow counter per source."""

    def __init__(self, maxsize: int = 10_000, put_timeout_s: float = 0.5) -> None:
        self._q: queue.Queue[RawRecord] = queue.Queue(maxsize=maxsize)
        self._timeout = put_timeout_s
        self._lock = threading.Lock()
        self._dropped: dict[str, int] = {}
        self.maxsize = maxsize

    def put(self, record: RawRecord) -> bool:
        try:
            self._q.put(record, timeout=self._timeout)
            return True
        except queue.Full:
            with self._lock:
                self._dropped[record.source_id] = self._dropped.get(record.source_id, 0) + 1
            return False

    def try_put(self, record: RawRecord) -> bool:
        """Enqueue without counting a drop: the caller keeps the record's cursor and re-reads it."""
        try:
            self._q.put(record, timeout=self._timeout)
            return True
        except queue.Full:
            return False

    def get_batch(self, max_items: int, timeout_s: float) -> list[RawRecord]:
        out: list[RawRecord] = []
        try:
            out.append(self._q.get(timeout=timeout_s))
        except queue.Empty:
            return out
        while len(out) < max_items:
            try:
                out.append(self._q.get_nowait())
            except queue.Empty:
                break
        return out

    def take_overflow(self) -> dict[str, int]:
        with self._lock:
            dropped, self._dropped = self._dropped, {}
        return dropped

    def qsize(self) -> int:
        return self._q.qsize()


# --------------------------------------------------------------------------- file tailer
@dataclass
class FileTailer:
    """Poll-based tailer. The file is opened per poll so rotation never blocks on Windows.

    The cursor only ever advances past *complete* lines: a partially written last line is left in
    the file and read again on the next poll, so there is no in-memory buffer to lose on restart.
    Every record carries the cursor that points just past it, and the pipeline commits that
    cursor in the same transaction as the event.
    """

    source_id: str
    path: Path
    host: str
    fmt: str = "auto"
    log_alias: str | None = None
    log_file: str | None = None
    cursor: dict[str, Any] | None = None
    start_at: str = "beginning"
    max_bytes: int = 4 * READ_CHUNK
    #: Treat an unterminated last line as complete (one-shot replay of a finished file).
    emit_partial: bool = False
    notes: list[str] = field(default_factory=list, repr=False)
    #: Set when ``path``'s file name is a glob: ``path`` is then the match being followed.
    pattern: Path | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        self.path = Path(self.path)
        if _GLOB_CHARS.intersection(self.path.name):
            self.pattern = self.path
        if self.log_file is None:
            name = self.path.name
            if self.pattern is not None:
                # ``access.log.*`` -> ``access.log``: one stable name across the dated files.
                name = name[:min(name.index(c) for c in _GLOB_CHARS if c in name)].rstrip("._-")
            self.log_file = name or "log"

    def poll(self) -> list[RawRecord]:
        """Read new lines and move ``self.cursor`` past them (``rewind`` undoes that)."""
        records: list[RawRecord] = []
        cursor = dict(self.cursor) if self.cursor is not None else None
        if self.pattern is not None:
            latest = self._latest_match()
            if latest is None:
                return []
            following = cursor.get("path") if cursor else None
            if cursor is not None and following and following != latest.name:
                # The writer moved on to a newer file. The old one is still on disk under its
                # own name, so finish it from the saved offset before switching.
                records += self._read(self.pattern.parent / str(following), dict(cursor),
                                      final=True)
                cursor = None
                self.start_at = "beginning"
            self.path = latest
        try:
            stat = self.path.stat()
        except FileNotFoundError:
            return records
        identity = _identity(stat)
        fingerprint = _fingerprint(self.path)

        if cursor is None:
            offset = stat.st_size if self.start_at == "end" else 0
            cursor = self._new_cursor(identity, offset, fingerprint)
        elif cursor.get("file_id") != identity:
            # Rotated: finish the old file from the saved offset if logrotate kept it as
            # ``<name>.1``, then start the new file from its beginning.
            rotated = self._find_rotated(cursor)
            if rotated is not None:
                records += self._read(rotated, dict(cursor), final=True)
            else:
                self.notes.append(f"{self.path.name}: rotated while offline; old tail unreadable")
            cursor = self._new_cursor(identity, 0, fingerprint)
        elif (stat.st_size < int(cursor.get("offset", 0))
              or not self._same_head(cursor, fingerprint)):
            # copytruncate, or the file rewritten in place under the same identity.
            self.notes.append(f"{self.path.name}: truncated or rewritten, restarting at offset 0")
            cursor = self._new_cursor(identity, 0, fingerprint)

        if fingerprint and cursor.get("fingerprint") != fingerprint:
            # The head grew (a file shorter than FINGERPRINT_BYTES): remember the longer head.
            cursor = {**cursor, "fingerprint": fingerprint}
        records += self._read(self.path, cursor)
        if records and records[-1].cursor and records[-1].cursor.get("file_id") == identity:
            cursor = dict(records[-1].cursor)
        self.cursor = cursor
        return records

    def position(self) -> dict[str, Any] | None:
        return dict(self.cursor) if self.cursor is not None else None

    def rewind(self, position: dict[str, Any] | None) -> None:
        self.cursor = dict(position) if position is not None else None

    def _new_cursor(self, identity: str, offset: int, fingerprint: str) -> dict[str, Any]:
        cursor: dict[str, Any] = {"file_id": identity, "offset": offset,
                                  "fingerprint": fingerprint}
        if self.pattern is not None:
            cursor["path"] = self.path.name
        return cursor

    def _latest_match(self) -> Path | None:
        """Newest match by name: dated names (``YYYY-MM-DD``) sort in time order."""
        assert self.pattern is not None
        try:
            matches = [p for p in self.pattern.parent.glob(self.pattern.name) if p.is_file()]
        except OSError:
            return None
        return max(matches, key=lambda p: p.name) if matches else None

    @staticmethod
    def _same_head(cursor: dict[str, Any], fingerprint: str) -> bool:
        saved = str(cursor.get("fingerprint") or "")
        return (not saved or not fingerprint or saved == fingerprint
                or _prefix_match(saved, fingerprint))

    def _find_rotated(self, cursor: dict[str, Any]) -> Path | None:
        for candidate in (self.path.with_name(self.path.name + ".1"),
                          self.path.with_name(self.path.name + ".0")):
            try:
                if _identity(candidate.stat()) == cursor.get("file_id"):
                    return candidate
            except FileNotFoundError:
                continue
        return None

    def _read(self, path: Path, cursor: dict[str, Any], *, final: bool = False) -> list[RawRecord]:
        offset = int(cursor.get("offset", 0))
        try:
            with path.open("rb") as handle:
                handle.seek(offset)
                data = handle.read(self.max_bytes)
        except FileNotFoundError:
            return []
        out: list[RawRecord] = []
        lines = data.split(b"\n")
        tail = lines.pop()
        pos = offset
        for raw in lines:
            end = pos + len(raw) + 1
            if raw.strip():
                out.append(self._record(raw, pos, end, cursor))
            pos = end
        # The unterminated tail waits for its newline, unless it is the last line of a rotated
        # file (it will never get one) or is pathologically long.
        if tail.strip() and (final or self.emit_partial or len(tail) > MAX_PARTIAL):
            out.append(self._record(tail, pos, pos + len(tail), cursor))
        return out

    def _record(self, raw: bytes, start: int, end: int, cursor: dict[str, Any]) -> RawRecord:
        return RawRecord(
            source_id=self.source_id,
            line=raw.rstrip(b"\r").decode("utf-8", errors="replace"),
            fmt=self.fmt,
            host=self.host,
            cursor={**cursor, "offset": end},
            origin=f"{cursor.get('file_id')}:{start}",
            log_file=self.log_file,
            log_alias=self.log_alias,
        )


def _identity(stat: os.stat_result) -> str:
    return f"{stat.st_dev}:{stat.st_ino}"


def _fingerprint(path: Path) -> str:
    try:
        with path.open("rb") as handle:
            head = handle.read(FINGERPRINT_BYTES)
    except OSError:
        return ""
    if not head:
        return ""
    return f"{len(head)}:{hashlib.sha256(head).hexdigest()}"


def _prefix_match(saved: str, current: str) -> bool:
    """Saved fingerprint of a shorter head is still valid if the file merely grew."""
    try:
        saved_len = int(saved.split(":", 1)[0])
        current_len = int(current.split(":", 1)[0])
    except ValueError:
        return False
    return saved_len < current_len


# --------------------------------------------------------------------------- docker
Runner = Callable[[list[str], float], tuple[int, str, str]]


def run_cmd(argv: list[str], timeout_s: float) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout_s,
                              check=False, encoding="utf-8", errors="replace")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, "", str(exc)
    return proc.returncode, proc.stdout, proc.stderr


@dataclass
class DockerLogCollector:
    """``docker logs`` poller. The cursor is the last Docker timestamp in integer nanoseconds."""

    source_id: str
    container: str
    host: str
    fmt: str = "auto"
    log_alias: str | None = None
    log_file: str | None = None
    cursor: dict[str, Any] | None = None
    initial_tail: int = 1000
    timeout_s: float = 15.0
    runner: Runner = run_cmd
    docker: str = "docker"
    notes: list[str] = field(default_factory=list, repr=False)

    def poll(self) -> list[RawRecord]:
        argv = [self.docker, "logs", "--timestamps"]
        last_ns = int(self.cursor["ts_ns"]) if self.cursor and "ts_ns" in self.cursor else None
        if last_ns is None:
            argv += ["--tail", str(self.initial_tail)]
        else:
            argv += ["--since", str(self.cursor["ts"])]  # type: ignore[index]
        argv.append(self.container)
        code, stdout, stderr = self.runner(argv, self.timeout_s)
        if code != 0:
            self.notes.append(f"docker logs {self.container} failed: {stderr.strip()[:200]}")
            return []
        out: list[RawRecord] = []
        # ``docker logs`` writes the container's stderr to its own stderr; both are evidence.
        lines = [line for line in (stdout + "\n" + stderr).splitlines() if line.strip()]
        stamped: list[tuple[int, str, str]] = []
        for line in lines:
            ts, _, rest = line.partition(" ")
            ns = docker_ts_ns(ts)
            if ns is None:
                continue
            stamped.append((ns, ts, rest))
        stamped.sort(key=lambda item: item[0])
        # ``--since`` is inclusive, so lines at the cursor's exact nanosecond come back again;
        # ``seen`` counts how many of those were already emitted.
        seen = int(self.cursor.get("seen", 0)) if self.cursor else 0
        occurrence = 0
        for ns, ts, rest in stamped:
            if last_ns is not None and ns < last_ns:
                continue
            if last_ns is not None and ns == last_ns:
                occurrence += 1
                if occurrence <= seen:
                    continue
                seen = occurrence
            else:
                last_ns, seen, occurrence = ns, 1, 1
            self.cursor = {"ts": ts, "ts_ns": ns, "seen": seen}
            out.append(RawRecord(
                source_id=self.source_id,
                line=f"{ts} {rest}",
                fmt="docker" if self.fmt == "auto" else self.fmt,
                host=self.host,
                cursor={"ts": ts, "ts_ns": ns, "seen": seen},
                origin=f"{self.container}:{ns}:{seen}",
                log_file=self.log_file,
                log_alias=self.log_alias,
            ))
        return out

    def position(self) -> dict[str, Any] | None:
        return dict(self.cursor) if self.cursor is not None else None

    def rewind(self, position: dict[str, Any] | None) -> None:
        self.cursor = dict(position) if position is not None else None


@dataclass
class _Snapshotter:
    """Base for diffing pollers: the first poll inventories, later polls emit differences."""

    source_id: str
    host: str
    #: The inventory the next poll diffs against. It is persisted (as the source's cursor, in the
    #: same transaction as the events it produced) so a restart still sees what changed offline.
    previous: dict[str, dict[str, Any]] | None = None

    def snapshot(self) -> dict[str, dict[str, Any]] | None:  # pragma: no cover - abstract
        raise NotImplementedError

    def poll(self) -> list[RawRecord]:
        current = self.snapshot()
        if current is None:
            return []
        now = datetime.now(UTC)
        out: list[RawRecord] = []
        if self.previous is None:
            running: dict[str, dict[str, Any]] = {}
            for key, fields in sorted(current.items()):
                running[key] = fields
                out.append(self._record(self.inventory_action, fields, now, kind="state",
                                        cursor={"previous": dict(running)}))
        else:
            running = dict(self.previous)
            for key in sorted(set(current) - set(self.previous)):
                running[key] = current[key]
                out.append(self._record(self.added_action, current[key], now,
                                        cursor={"previous": dict(running)}))
            for key in sorted(set(self.previous) - set(current)):
                running.pop(key, None)
                out.append(self._record(self.removed_action, self.previous[key], now,
                                        cursor={"previous": dict(running)}))
        self.previous = current
        if out:
            # The last record carries the full current inventory as its cursor, so the pipeline
            # persists it in the same transaction as the events it produced.
            last = out[-1]
            out[-1] = RawRecord(
                source_id=last.source_id, line=last.line, fmt=last.fmt, host=last.host,
                cursor={"previous": current}, origin=last.origin, log_file=last.log_file,
                log_alias=last.log_alias, received_at=last.received_at, preset=last.preset,
            )
        return out

    def position(self) -> dict[str, dict[str, Any]] | None:
        return dict(self.previous) if self.previous is not None else None

    def rewind(self, position: dict[str, dict[str, Any]] | None) -> None:
        self.previous = dict(position) if position is not None else None

    inventory_action = "state"
    added_action = "added"
    removed_action = "removed"
    dataset = "host"
    category = "host"

    def _record(self, action: str, fields: dict[str, Any], now: datetime, *,
                kind: str = "event", cursor: dict[str, Any] | None = None) -> RawRecord:
        message = f"{action} " + " ".join(f"{k}={v}" for k, v in sorted(fields.items()))
        return RawRecord(
            source_id=self.source_id,
            line=message,
            fmt="event",
            host=self.host,
            cursor=cursor,
            received_at=now,
            preset={
                "@timestamp": now,
                "event.dataset": self.dataset,
                "event.category": self.category,
                "event.action": action,
                "event.kind": kind,
                "message": message,
                **fields,
            },
        )


@dataclass
class DockerPsSnapshotter(_Snapshotter):
    runner: Runner = run_cmd
    docker: str = "docker"
    timeout_s: float = 15.0
    inventory_action = "container_running"
    added_action = "container_started"
    removed_action = "container_stopped"
    dataset = "container"
    category = "host"

    def snapshot(self) -> dict[str, dict[str, Any]] | None:
        code, stdout, _ = self.runner(
            [self.docker, "ps", "--no-trunc", "--format", "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Ports}}"],
            self.timeout_s,
        )
        if code != 0:
            return None
        out: dict[str, dict[str, Any]] = {}
        for line in stdout.splitlines():
            parts = line.split("\t")
            if len(parts) < 3:
                continue
            cid, name, image = parts[0], parts[1], parts[2]
            out[cid] = {"container.id": cid[:64], "container.name": name,
                        "container.image.name": image,
                        "container.ports": parts[3] if len(parts) > 3 else ""}
        return out


@dataclass
class ListenPortSnapshotter(_Snapshotter):
    """Listening TCP sockets from ``/proc/net/tcp{,6}`` (Linux), or ``ss`` when available."""

    proc_root: Path = Path("/proc")
    inventory_action = "port_listening"
    added_action = "port_opened"
    removed_action = "port_closed"
    dataset = "network"
    category = "network"

    def snapshot(self) -> dict[str, dict[str, Any]] | None:
        ports: dict[str, dict[str, Any]] = {}
        found_any = False
        for name, family in (("tcp", "ipv4"), ("tcp6", "ipv6")):
            path = self.proc_root / "net" / name
            try:
                text = path.read_text(encoding="ascii", errors="replace")
            except OSError:
                continue
            found_any = True
            for line in text.splitlines()[1:]:
                cols = line.split()
                if len(cols) < 4 or cols[3] != "0A":  # 0A == TCP_LISTEN
                    continue
                addr, _, port_hex = cols[1].rpartition(":")
                port = int(port_hex, 16)
                bind = _proc_addr(addr, family)
                # The bind address is part of the identity: 127.0.0.1:8080 -> 0.0.0.0:8080 is an
                # exposure change, not the same port.
                key = f"tcp/{bind}/{port}"
                ports.setdefault(key, {"destination.ip": bind, "destination.port": port,
                                       "network.transport": "tcp", "network.type": family})
        if not found_any:
            return self._ss_fallback()
        return ports

    def _ss_fallback(self) -> dict[str, dict[str, Any]] | None:
        if shutil.which("ss") is None:
            return None
        code, stdout, _ = run_cmd(["ss", "-ltnH"], 10)
        if code != 0:
            return None
        ports: dict[str, dict[str, Any]] = {}
        for line in stdout.splitlines():
            cols = line.split()
            if len(cols) < 4:
                continue
            host, _, port = cols[3].rpartition(":")
            if port.isdigit():
                bind = _ss_addr(host)
                ports[f"tcp/{bind}/{port}"] = {"destination.ip": bind,
                                               "destination.port": int(port),
                                               "network.transport": "tcp"}
        return ports


def _proc_addr(addr: str, family: str) -> str:
    """Decode a ``/proc/net/tcp{,6}`` hex address (little-endian 32-bit words) to text."""
    try:
        raw = bytes.fromhex(addr)
        if family == "ipv4" and len(raw) == 4:
            return str(ipaddress.IPv4Address(raw[::-1]))
        if family == "ipv6" and len(raw) == 16:
            words = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
            ip = ipaddress.IPv6Address(words)
            return str(ip.ipv4_mapped or ip)
    except ValueError:
        pass
    return addr


def _ss_addr(host: str) -> str:
    host = host.strip("[]").split("%", 1)[0]
    if host in {"*", ""}:
        return "0.0.0.0"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def overflow_record(source_id: str, host: str, dropped: int, total: int) -> RawRecord:
    """The event a queue overflow becomes, so the gap is stored, alerted on and queryable."""
    now = datetime.now(UTC)
    message = (f"collector queue overflow: {dropped} record(s) from {source_id} were dropped "
               f"({total} dropped in total); events in this period are missing")
    return RawRecord(
        source_id=source_id,
        line=message,
        fmt="event",
        host=host,
        received_at=now,
        preset={
            "@timestamp": now,
            "event.dataset": "aegis.collector",
            "event.category": "host",
            "event.action": "collector_overflow",
            "event.kind": "state",
            "event.outcome": "failure",
            "message": message,
            "tags": ["evidence_gap"],
            "aegis.gap.kind": "partial_coverage",
            "aegis.gap.dropped": dropped,
            "aegis.gap.dropped_total": total,
        },
    )
