"""Stage 5: the local SQLite store (design 10, section 3.5).

One database file in WAL mode: the pipeline thread is the only writer, and readers (``log.query``,
the CLI, the sender) open their own connections. Four tables:

* ``events``      every normalised event, indexed columns plus the full ECS JSON body;
* ``events_fts``  FTS5 over the message-like fields, rowid-aligned with ``events``;
* ``alerts``      deduplicated alerts plus their ``siem_alert_v1`` payload, which doubles as the
                  ingest outbox (``sent_at IS NULL`` means not yet accepted by Laravel);
* ``state``       collector cursors, rule-engine checkpoint, suppressions, overflow counters.

``commit`` writes events, cursors, alerts and the rule checkpoint in **one transaction**. That
single property is what makes a restart lose nothing and duplicate nothing: either the events and
the cursor that points past them both land, or neither does.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Collection, Iterable, Iterator, Sequence

from harness.siem.events import SiemEvent, iso

SCHEMA_VERSION = 1

#: ``log.query`` bounds (design 10, 3.6): a time range and a row limit are always required.
QUERY_MAX_LIMIT = 500
QUERY_MAX_RANGE = timedelta(days=7)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id           INTEGER PRIMARY KEY,
    event_id     TEXT NOT NULL UNIQUE,
    ts           TEXT NOT NULL,
    ts_epoch     REAL NOT NULL,
    ingested_at  TEXT NOT NULL,
    ingested_epoch REAL NOT NULL,
    host         TEXT NOT NULL,
    source       TEXT NOT NULL,
    kind         TEXT NOT NULL,
    dataset      TEXT NOT NULL,
    category     TEXT NOT NULL,
    action       TEXT NOT NULL,
    outcome      TEXT NOT NULL,
    src_ip       TEXT,
    user_name    TEXT,
    raw_sha256   TEXT NOT NULL,
    trust        TEXT NOT NULL,
    body         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts_epoch);
CREATE INDEX IF NOT EXISTS events_ingested ON events(ingested_epoch);
CREATE INDEX IF NOT EXISTS events_host_ts ON events(host, ts_epoch);
CREATE INDEX IF NOT EXISTS events_src_ts ON events(src_ip, ts_epoch);
CREATE INDEX IF NOT EXISTS events_action_ts ON events(action, ts_epoch);

CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
    message, original, user_name, url, user_agent, tokenize = 'unicode61'
);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id       TEXT PRIMARY KEY,
    rule_id        TEXT NOT NULL,
    rule_name      TEXT NOT NULL,
    category       TEXT,
    severity       TEXT NOT NULL,
    host           TEXT NOT NULL,
    entity         TEXT NOT NULL,
    first_seen     TEXT NOT NULL,
    last_seen      TEXT NOT NULL,
    event_count    INTEGER NOT NULL,
    status         TEXT NOT NULL DEFAULT 'new',
    event_ids      TEXT NOT NULL,
    payload        TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    sent_at        TEXT,
    send_attempts  INTEGER NOT NULL DEFAULT 0,
    next_attempt_at REAL NOT NULL DEFAULT 0,
    last_status    INTEGER,
    last_error     TEXT,
    triage_run_id  TEXT,
    verdict        TEXT
);
CREATE INDEX IF NOT EXISTS alerts_outbox ON alerts(sent_at, next_attempt_at);
CREATE INDEX IF NOT EXISTS alerts_rule_entity ON alerts(rule_id, host, entity);

CREATE TABLE IF NOT EXISTS state (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""

ALERT_STATUSES = ("new", "triaging", "triaged", "closed")

#: Alerts the ingest endpoint refused for a reason a retry cannot fix (issue #9 status table:
#: 401/403/413/422; 400/404 are treated the same way). 429 and 5xx are not in here: they retry.
PERMANENT_STATUSES = frozenset({400, 401, 403, 404, 413, 422})


@dataclass(frozen=True, slots=True)
class AlertRow:
    """An alert as the store keeps it. ``payload`` is the ``siem_alert_v1`` document."""

    alert_id: str
    rule_id: str
    rule_name: str
    category: str | None
    severity: str
    host: str
    entity: str
    first_seen: str
    last_seen: str
    event_count: int
    status: str
    event_ids: list[str]
    payload: dict[str, Any]
    sent_at: str | None = None
    send_attempts: int = 0
    last_status: int | None = None
    last_error: str | None = None


class EventStore:
    """Thread-safe wrapper around one SQLite connection (one writer, WAL readers elsewhere)."""

    def __init__(self, path: Path | str, *, read_only: bool = False) -> None:
        self.path = Path(path)
        self._lock = threading.RLock()
        if read_only:
            uri = f"file:{self.path.as_posix()}?mode=ro"
            self._conn = sqlite3.connect(uri, uri=True, check_same_thread=False, timeout=10,
                                         isolation_level=None)
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            # Autocommit mode: every multi-statement write below opens its own explicit
            # transaction, so atomicity is visible in the code rather than implied by the driver.
            self._conn = sqlite3.connect(self.path, check_same_thread=False, timeout=10,
                                         isolation_level=None)
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.executescript(_SCHEMA)
            self._conn.execute(
                "INSERT OR IGNORE INTO state(key, value, updated_at) VALUES (?, ?, ?)",
                ("schema_version", json.dumps(SCHEMA_VERSION), _now()),
            )
            self._conn.commit()
        self._conn.row_factory = sqlite3.Row

    # ------------------------------------------------------------------ lifecycle
    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> EventStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def journal_mode(self) -> str:
        with self._lock:
            return str(self._conn.execute("PRAGMA journal_mode").fetchone()[0])

    # ------------------------------------------------------------------ writes
    def commit(
        self,
        events: Sequence[SiemEvent] = (),
        *,
        cursors: dict[str, dict[str, Any]] | None = None,
        alerts_new: Sequence[AlertRow] = (),
        alerts_update: Sequence[AlertRow] = (),
        state: dict[str, Any] | None = None,
    ) -> int:
        """Write one batch atomically. Returns how many events were newly inserted.

        An event whose ``event_id`` is already stored is skipped (``INSERT OR IGNORE``): a
        deterministic id plus this rule is the second guard against duplicates after a restart.
        """
        inserted = 0
        now = _now()
        with self._lock:
            conn = self._conn
            try:
                conn.execute("BEGIN IMMEDIATE")
                for event in events:
                    doc = event.to_doc()
                    cur = conn.execute(
                        "INSERT OR IGNORE INTO events(event_id, ts, ts_epoch, ingested_at, "
                        "ingested_epoch, host, source, kind, dataset, category, action, outcome, "
                        "src_ip, user_name, raw_sha256, trust, body) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (
                            event.event_id,
                            doc["@timestamp"],
                            event.epoch,
                            doc["event.ingested"],
                            event.ingested_at.timestamp(),
                            event.host,
                            event.source_id,
                            event.kind,
                            event.dataset,
                            event.category,
                            event.action,
                            event.outcome,
                            event.fields.get("source.ip"),
                            event.fields.get("user.name"),
                            event.raw_sha256,
                            event.trust,
                            json.dumps(doc, ensure_ascii=False, default=str),
                        ),
                    )
                    if cur.rowcount:
                        inserted += 1
                        conn.execute(
                            "INSERT INTO events_fts(rowid, message, original, user_name, url, "
                            "user_agent) VALUES (?,?,?,?,?,?)",
                            (
                                cur.lastrowid,
                                event.message,
                                event.raw,
                                event.fields.get("user.name") or "",
                                event.fields.get("url.original") or "",
                                event.fields.get("user_agent.original") or "",
                            ),
                        )
                for alert in alerts_new:
                    conn.execute(
                        "INSERT OR IGNORE INTO alerts(alert_id, rule_id, rule_name, category, "
                        "severity, host, entity, first_seen, last_seen, event_count, status, "
                        "event_ids, payload, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (
                            alert.alert_id,
                            alert.rule_id,
                            alert.rule_name,
                            alert.category,
                            alert.severity,
                            alert.host,
                            alert.entity,
                            alert.first_seen,
                            alert.last_seen,
                            alert.event_count,
                            alert.status,
                            json.dumps(alert.event_ids),
                            json.dumps(alert.payload, ensure_ascii=False),
                            now,
                        ),
                    )
                for alert in alerts_update:
                    conn.execute(
                        "UPDATE alerts SET last_seen = ?, event_count = ?, event_ids = ? "
                        "WHERE alert_id = ?",
                        (alert.last_seen, alert.event_count, json.dumps(alert.event_ids),
                         alert.alert_id),
                    )
                    if alert.payload:
                        _refresh_outbox_payload(conn, alert)
                for source_id, cursor in (cursors or {}).items():
                    _put_state(conn, f"cursor:{source_id}", cursor, now)
                for key, value in (state or {}).items():
                    _put_state(conn, key, value, now)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        return inserted

    def set_state(self, key: str, value: Any) -> None:
        with self._lock:
            _put_state(self._conn, key, value, _now())
            self._conn.commit()

    def get_state(self, key: str, default: Any = None) -> Any:
        with self._lock:
            row = self._conn.execute("SELECT value FROM state WHERE key = ?", (key,)).fetchone()
        return json.loads(row["value"]) if row else default

    def cursor(self, source_id: str) -> dict[str, Any] | None:
        value = self.get_state(f"cursor:{source_id}")
        return value if isinstance(value, dict) else None

    # ------------------------------------------------------------------ retention
    def prune(self, *, max_age: timedelta | None = None, max_events: int | None = None) -> int:
        """Apply the retention cap (age or row count, whichever bites first).

        Age is *storage* age (ingest time), not event time: a replayed or late-arriving old log
        is kept for the full retention period after it lands, like any other evidence.
        """
        removed = 0
        with self._lock:
            conn = self._conn
            conn.execute("BEGIN IMMEDIATE")
            try:
                ids: list[int] = []
                if max_age is not None:
                    cutoff = (datetime.now(UTC) - max_age).timestamp()
                    ids += [r[0] for r in conn.execute(
                        "SELECT id FROM events WHERE ingested_epoch < ?", (cutoff,))]
                if max_events is not None:
                    total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
                    excess = total - max_events
                    if excess > 0:
                        ids += [r[0] for r in conn.execute(
                            "SELECT id FROM events ORDER BY ingested_epoch, id LIMIT ?", (excess,))]
                for chunk in _chunks(sorted(set(ids)), 500):
                    marks = ",".join("?" * len(chunk))
                    conn.execute(f"DELETE FROM events_fts WHERE rowid IN ({marks})", chunk)
                    removed += conn.execute(
                        f"DELETE FROM events WHERE id IN ({marks})", chunk).rowcount
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        return removed

    # ------------------------------------------------------------------ reads
    def count_events(self) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])

    def count_fts(self) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) FROM events_fts").fetchone()[0])

    def existing_event_ids(self, event_ids: Iterable[str]) -> set[str]:
        ids = list(event_ids)
        found: set[str] = set()
        with self._lock:
            for chunk in _chunks(ids, 500):
                marks = ",".join("?" * len(chunk))
                found.update(r[0] for r in self._conn.execute(
                    f"SELECT event_id FROM events WHERE event_id IN ({marks})", chunk))
        return found

    def get_events(self, event_ids: Iterable[str]) -> list[dict[str, Any]]:
        ids = list(event_ids)
        out: list[dict[str, Any]] = []
        with self._lock:
            for chunk in _chunks(ids, 500):
                marks = ",".join("?" * len(chunk))
                rows = self._conn.execute(
                    f"SELECT body FROM events WHERE event_id IN ({marks}) ORDER BY ts_epoch, id",
                    chunk,
                ).fetchall()
                out.extend(json.loads(r["body"]) for r in rows)
        return out

    def query(
        self,
        *,
        start: datetime,
        end: datetime,
        limit: int,
        host: str | None = None,
        text: str | None = None,
        action: str | None = None,
        src_ip: str | None = None,
        user: str | None = None,
        category: str | None = None,
    ) -> list[dict[str, Any]]:
        """Bounded, parameterised read used by ``log.query`` and the CLI.

        A time range and a row limit are mandatory and capped; ``text`` is a full-text search
        whose terms are quoted, so attacker-authored search text cannot reach FTS5 query syntax.
        """
        if start.tzinfo is None or end.tzinfo is None:
            raise ValueError("start and end must be timezone-aware")
        if end < start:
            raise ValueError("end must not be before start")
        if end - start > QUERY_MAX_RANGE:
            raise ValueError(f"time range exceeds {QUERY_MAX_RANGE.days} days")
        if not 1 <= limit <= QUERY_MAX_LIMIT:
            raise ValueError(f"limit must be between 1 and {QUERY_MAX_LIMIT}")
        clauses = ["e.ts_epoch >= ?", "e.ts_epoch <= ?"]
        params: list[Any] = [start.timestamp(), end.timestamp()]
        for column, value in (("host", host), ("action", action), ("src_ip", src_ip),
                              ("user_name", user), ("category", category)):
            if value:
                clauses.append(f"e.{column} = ?")
                params.append(value)
        join = ""
        if text:
            match = fts_quote(text)
            if match:
                join = "JOIN events_fts f ON f.rowid = e.id"
                clauses.append("events_fts MATCH ?")
                params.append(match)
        sql = (
            f"SELECT e.body FROM events e {join} WHERE {' AND '.join(clauses)} "
            "ORDER BY e.ts_epoch, e.id LIMIT ?"
        )
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [json.loads(r["body"]) for r in rows]

    # ------------------------------------------------------------------ alerts
    def alerts(self, *, status: str | None = None, limit: int = 100) -> list[AlertRow]:
        sql = "SELECT * FROM alerts"
        params: list[Any] = []
        if status:
            sql += " WHERE status = ?"
            params.append(status)
        sql += " ORDER BY created_at DESC, alert_id LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [_alert_row(r) for r in rows]

    def get_alert(self, alert_id: str) -> AlertRow | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM alerts WHERE alert_id = ?",
                                     (alert_id,)).fetchone()
        return _alert_row(row) if row else None

    def open_alerts(self) -> list[AlertRow]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM alerts WHERE status != 'closed' ORDER BY last_seen").fetchall()
        return [_alert_row(r) for r in rows]

    def pending_alerts(self, *, limit: int = 50, now: float | None = None,
                       hosts: Collection[str] | None = None) -> list[AlertRow]:
        """The outbox: alerts not yet accepted and not permanently refused, due for an attempt.

        ``hosts`` limits it to alerts the sender holds credentials for, so alerts for an
        unconfigured server wait in place instead of filling every batch.
        """
        due = now if now is not None else datetime.now(UTC).timestamp()
        marks = ",".join(str(s) for s in sorted(PERMANENT_STATUSES))
        where, params = "", []
        if hosts is not None:
            if not hosts:
                return []
            where = f" AND host IN ({','.join('?' * len(hosts))})"
            params = sorted(hosts)
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM alerts WHERE sent_at IS NULL AND next_attempt_at <= ? AND "
                f"(last_status IS NULL OR last_status NOT IN ({marks})){where} "
                "ORDER BY created_at, alert_id LIMIT ?",
                (due, *params, limit),
            ).fetchall()
        return [_alert_row(r) for r in rows]

    def unsent_by_host(self) -> dict[str, int]:
        """Alerts still in the outbox (not accepted, not refused), counted per host."""
        marks = ",".join(str(s) for s in sorted(PERMANENT_STATUSES))
        with self._lock:
            rows = self._conn.execute(
                "SELECT host, COUNT(*) FROM alerts WHERE sent_at IS NULL AND "
                f"(last_status IS NULL OR last_status NOT IN ({marks})) GROUP BY host").fetchall()
        return {str(host): int(count) for host, count in rows}

    def record_send(
        self,
        alert_id: str,
        *,
        status: int | None,
        error: str | None,
        sent: bool,
        retry_at: float | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE alerts SET send_attempts = send_attempts + 1, last_status = ?, "
                "last_error = ?, sent_at = CASE WHEN ? THEN ? ELSE sent_at END, "
                "next_attempt_at = ? WHERE alert_id = ?",
                (status, error, 1 if sent else 0, _now(), retry_at or 0, alert_id),
            )
            self._conn.commit()

    def retry_refused(self) -> int:
        """Put permanently refused alerts back in the outbox (after fixing a token, say).

        Alerts waiting out a 429/5xx backoff are left alone: they are not refused, and resetting
        them would skip the backoff.
        """
        marks = ",".join(str(s) for s in sorted(PERMANENT_STATUSES))
        with self._lock:
            return self._conn.execute(
                "UPDATE alerts SET last_status = NULL, next_attempt_at = 0 "
                f"WHERE sent_at IS NULL AND last_status IN ({marks})").rowcount

    def set_alert_status(self, alert_id: str, status: str) -> None:
        if status not in ALERT_STATUSES:
            raise ValueError(f"unknown alert status {status!r}")
        with self._lock:
            self._conn.execute("UPDATE alerts SET status = ? WHERE alert_id = ?",
                               (status, alert_id))
            self._conn.commit()

    def iter_bodies(self) -> Iterator[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT body FROM events ORDER BY ts_epoch, id").fetchall()
        for row in rows:
            yield json.loads(row["body"])


# ---------------------------------------------------------------------- helpers
_FTS_TOKEN = re.compile(r"[\w.@:/-]+", re.UNICODE)


def fts_quote(text: str) -> str:
    """Turn free text into an FTS5 query of quoted phrase terms (implicit AND).

    Only word-ish runs survive, and each is wrapped in double quotes, so operators (``NEAR``,
    ``OR``, column filters, ``*``) in attacker-influenced text are searched for, never executed.
    """
    terms = [t.replace('"', "") for t in _FTS_TOKEN.findall(text)][:16]
    return " ".join(f'"{t}"' for t in terms if t)


def _refresh_outbox_payload(conn: sqlite3.Connection, alert: AlertRow) -> None:
    """Fold an update into the not-yet-delivered ``siem_alert_v1`` payload of the same alert.

    Once an alert is accepted (``sent_at`` set) its payload is what the receiver holds and is
    left alone; before that the outbox copy would otherwise go out with a stale count and window.
    """
    row = conn.execute("SELECT payload FROM alerts WHERE alert_id = ? AND sent_at IS NULL",
                       (alert.alert_id,)).fetchone()
    if row is None:
        return
    try:
        old = json.loads(row["payload"] or "{}")
    except ValueError:
        return
    new = alert.payload
    if not old:
        return
    old_ctx, new_ctx = old.get("evidence_context", {}), new.get("evidence_context", {})
    excerpt = [*old_ctx.get("raw_excerpt", []), *new_ctx.get("raw_excerpt", [])]
    old_ctx["raw_excerpt"] = (excerpt[-20:] or old_ctx.get("raw_excerpt", []))
    for key in ("event_count", "window_seconds"):
        if key in new_ctx:
            old_ctx[key] = new_ctx[key]
    old["evidence_context"] = old_ctx
    meta = old.setdefault("metadata", {})
    for key in ("last_seen", "event_ids"):
        if key in (new.get("metadata") or {}):
            meta[key] = new["metadata"][key]
    conn.execute("UPDATE alerts SET payload = ? WHERE alert_id = ?",
                 (json.dumps(old, ensure_ascii=False), alert.alert_id))


def _put_state(conn: sqlite3.Connection, key: str, value: Any, now: str) -> None:
    conn.execute(
        "INSERT INTO state(key, value, updated_at) VALUES (?, ?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        (key, json.dumps(value, default=str), now),
    )


def _alert_row(row: sqlite3.Row) -> AlertRow:
    return AlertRow(
        alert_id=row["alert_id"],
        rule_id=row["rule_id"],
        rule_name=row["rule_name"],
        category=row["category"],
        severity=row["severity"],
        host=row["host"],
        entity=row["entity"],
        first_seen=row["first_seen"],
        last_seen=row["last_seen"],
        event_count=row["event_count"],
        status=row["status"],
        event_ids=json.loads(row["event_ids"]),
        payload=json.loads(row["payload"]),
        sent_at=row["sent_at"],
        send_attempts=row["send_attempts"],
        last_status=row["last_status"],
        last_error=row["last_error"],
    )


def _chunks(items: Sequence[Any], size: int) -> Iterator[list[Any]]:
    for i in range(0, len(items), size):
        yield list(items[i : i + size])


def _now() -> str:
    return iso(datetime.now(UTC))
