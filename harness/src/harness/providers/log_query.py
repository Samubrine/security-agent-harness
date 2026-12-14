"""Bounded, read-only SQLite ``log.query`` provider for Layer 1's event store (D28, Issue #11).

Delegates bounded queries to ``harness.siem.store.EventStore(db_path, read_only=True).query(...)``
when Layer 1's store module is installed (PR #18), and falls back to parameterized read-only
SQLite queries against the ``events`` / ``events_fts`` tables when ``EventStore`` is not yet
present. Supports both nested/dotted ECS event documents (``event.id``, ``aegis.raw_sha256``,
``event.original``, ``aegis.trust``, ``aegis.t3_fields``) and flat legacy rows.
"""

from __future__ import annotations

import importlib
import json
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Iterable

from harness.models import (
    EvidenceGap,
    EvidenceRef,
    Observation,
    ProviderExecution,
    ProviderSpec,
    TrustClass,
)
from harness.parsers.nginx_access import (
    HTTP_404_BURST_THRESHOLD,
    HTTP_AUTH_BURST_THRESHOLD,
    STRUCTURAL_REASONS,
    _AUTH_PATHS,
    _reasons as http_reasons,
)
from harness.parsers.registry import ParseContext, ParseResult, injection_observations
from harness.providers.base import ProviderRequest, ProviderResult, failed_result, make_gap
from harness.util import canonical_json, clamp_text, new_id, strip_control_chars

MEDIA_TYPE = "application/vnd.harness.log_query+json"
PARSER_NAME = "log_query_json"
PARSER_VERSION = "0.2.0"

MAX_QUERY_LIMIT = 200
DEFAULT_QUERY_LIMIT = 50

_INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "since": {"type": "string"},
        "until": {"type": "string"},
        "limit": {"type": "integer"},
        "src_ip": {"type": "string"},
        "host": {"type": "string"},
        "category": {"type": "string"},
        "action": {"type": "string"},
        "user": {"type": "string"},
        "text": {"type": "string"},
        "search": {"type": "string"},
        "deduplicate": {"type": "boolean"},
    },
    "required": ["since", "until", "limit"],
    "additionalProperties": False,
}


def _parse_iso(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(raw)
    except ValueError:
        return None


def _fts5_quote(term: str) -> str:
    """Quote free text as one FTS5 string so operators (``AND``, ``NEAR``, ``*``, ``col:``) are inert."""
    return '"' + term.replace('"', '""') + '"'


def _open_readonly(db_path: Path) -> sqlite3.Connection:
    resolved = db_path.resolve()
    uri = f"file:{resolved.as_posix()}?mode=ro"
    con = sqlite3.connect(uri, uri=True, timeout=5.0)
    con.row_factory = sqlite3.Row
    return con


def _table_columns(con: sqlite3.Connection, table: str) -> set[str]:
    rows = con.execute(f"PRAGMA table_info({table})").fetchall()
    return {str(row["name"]) for row in rows}


def _has_fts(con: sqlite3.Connection) -> bool:
    row = con.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'events_fts'"
    ).fetchone()
    return row is not None


def _has_foreign_events_table(db_path: Path) -> bool:
    """True when ``db_path`` has an ``events`` table that is not Layer 1's own layout.

    Such databases (older exports, hand-built fixtures) lack ``ts_epoch``/``body`` and so cannot be
    read by ``EventStore.query``; they go through the SQLite fallback instead.
    """
    try:
        con = _open_readonly(db_path)
    except sqlite3.Error:
        return False
    try:
        columns = _table_columns(con, "events")
    except sqlite3.Error:
        return False
    finally:
        con.close()
    return bool(columns) and not {"ts_epoch", "body"} <= columns


def _resolve_event_store_class() -> Any | None:
    """Import ``harness.siem.store.EventStore`` dynamically when Layer 1 is installed."""
    try:
        module = importlib.import_module("harness.siem.store")
    except ModuleNotFoundError:
        return None
    return getattr(module, "EventStore", None)


def _get_nested(mapping: dict[str, Any], dotted_key: str) -> Any:
    """Lookup either a literal dotted key ('event.id') or nested dicts (doc['event']['id'])."""
    if dotted_key in mapping and mapping[dotted_key] not in (None, ""):
        return mapping[dotted_key]
    current: Any = mapping
    for part in dotted_key.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current if current not in (None, "") else None


def _normalise_row(raw: dict[str, Any]) -> dict[str, Any]:
    body: dict[str, Any] = {}
    for body_key in ("body_json", "body", "payload", "doc_json", "ecs_json"):
        val = raw.get(body_key)
        if isinstance(val, str) and val.strip():
            try:
                parsed = json.loads(val)
                if isinstance(parsed, dict):
                    body = parsed
                    break
            except json.JSONDecodeError:
                pass
        elif isinstance(val, dict):
            body = val
            break

    def _pick(*keys: str, default: Any = "") -> Any:
        for k in keys:
            val = _get_nested(raw, k)
            if val not in (None, ""):
                return val
            if body:
                val = _get_nested(body, k)
                if val not in (None, ""):
                    return val
        return default

    raw_category = _pick("event.category", "category", "event_category", default="")
    if isinstance(raw_category, list):
        category = str(raw_category[0]) if raw_category else ""
    else:
        category = str(raw_category)

    t3_raw = _pick("aegis.t3_fields", "t3_fields", default=[])
    if isinstance(t3_raw, str):
        try:
            decoded_t3 = json.loads(t3_raw)
            t3_fields = [str(item) for item in decoded_t3] if isinstance(decoded_t3, list) else [t3_raw]
        except json.JSONDecodeError:
            t3_fields = [part.strip() for part in t3_raw.split(",") if part.strip()]
    elif isinstance(t3_raw, list):
        t3_fields = [str(item) for item in t3_raw if item]
    else:
        t3_fields = []

    trust_raw = str(_pick("aegis.trust", "trust", default="T3")).upper()
    trust = trust_raw if trust_raw in {"T1", "T2", "T3"} else "T3"

    original_text = clamp_text(
        strip_control_chars(str(_pick("event.original", "message", "raw", default=""))),
        600,
    )
    raw_sha256 = str(_pick("aegis.raw_sha256", "raw_sha256", "raw_hash", "raw_record_hash", default=""))
    event_id = str(_pick("event.id", "id", "event_id", default=new_id("ev")))

    t3_values: list[str] = []
    for field_path in t3_fields:
        t3_val = _pick(field_path, default="")
        if isinstance(t3_val, str) and t3_val.strip():
            t3_values.append(clamp_text(strip_control_chars(t3_val), 400))

    try:
        status_int = int(_pick("http.response.status_code", "status", "http_status", default=0) or 0)
    except (TypeError, ValueError):
        status_int = 0

    return {
        "event_id": event_id,
        "timestamp": str(_pick("@timestamp", "timestamp", "ts", default="")),
        "host": str(_pick("host.name", "host", "host_alias", "target", default="")),
        "source": str(_pick("log.file.path", "service.name", "source", "log_source", default="")),
        "category": category,
        "action": str(_pick("event.action", "action", default="")),
        "outcome": str(_pick("event.outcome", "outcome", "event_outcome", default="")),
        "src_ip": str(_pick("source.ip", "src_ip", "source_ip", default="")),
        "user_name": str(_pick("user.name", "user_name", "user", "username", default="")),
        "method": str(_pick("http.request.method", "method", "http_method", default="")),
        "path": str(_pick("url.original", "url.path", "path", "url_path", default="")),
        "status": status_int,
        "user_agent": str(_pick("user_agent.original", "user_agent", "agent", default="")),
        "message": original_text,
        "original": original_text,
        "raw_sha256": raw_sha256,
        "raw_hash": raw_sha256,
        "aegis_trust": trust,
        "t3_fields": t3_fields,
        "t3_values": t3_values,
    }


def _deduplicate_events(events: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    grouped: dict[tuple[Any, ...], dict[str, Any]] = {}
    order: list[tuple[Any, ...]] = []
    folded = 0
    for ev in events:
        key = (
            ev["source"],
            ev["category"],
            ev["action"],
            ev["src_ip"],
            ev["user_name"],
            ev["method"],
            ev["path"],
            ev["status"],
            ev["message"],
        )
        existing = grouped.get(key)
        if existing is None:
            raw_hashes = [ev["raw_sha256"]] if ev["raw_sha256"] else []
            entry = {
                **ev,
                "count": 1,
                "first_seen": ev["timestamp"],
                "last_seen": ev["timestamp"],
                "event_ids": [ev["event_id"]],
                "raw_hashes": raw_hashes,
            }
            grouped[key] = entry
            order.append(key)
        else:
            folded += 1
            existing["count"] += 1
            if ev["timestamp"] and (not existing["first_seen"] or ev["timestamp"] < existing["first_seen"]):
                existing["first_seen"] = ev["timestamp"]
            if ev["timestamp"] and ev["timestamp"] > existing["last_seen"]:
                existing["last_seen"] = ev["timestamp"]
            if len(existing["event_ids"]) < 50 and ev["event_id"] not in existing["event_ids"]:
                existing["event_ids"].append(ev["event_id"])
            if ev["raw_sha256"] and len(existing["raw_hashes"]) < 50 and ev["raw_sha256"] not in existing["raw_hashes"]:
                existing["raw_hashes"].append(ev["raw_sha256"])
    return [grouped[k] for k in order], folded


@dataclass
class LogQueryProvider:
    """Bounded read-only provider over Layer 1's SQLite WAL/FTS5 ``events`` database."""

    db_path: Path | None = None
    max_limit: int = MAX_QUERY_LIMIT
    event_store_cls: Any | None = None
    #: The host alias an alert investigation is scoped to. When set, queries are pinned to it and a
    #: different model-supplied ``host`` is refused. Unset for free-form (non-alert) runs.
    pinned_host: str | None = None

    @property
    def spec(self) -> ProviderSpec:
        return ProviderSpec(
            id="native:log_query",
            kind="native",
            capabilities=["log.query"],
            input_schema=_INPUT_SCHEMA,
            output_media_type=MEDIA_TYPE,
            parser=PARSER_NAME,
            risk="LOW",
            trust_class="local_tool",
            requires_network_egress=False,
            timeout_s=30,
            idempotent=True,
            estimated_cost={"latency_ms": 25, "token_payload_hint": 1500},
            description=(
                "Bounded, parameterized read-only query over Layer 1's SQLite events store "
                "via EventStore.query (requires since, until, and limit)."
            ),
        )

    def invoke(self, request: ProviderRequest) -> ProviderResult:
        if request.grant.kind != "fs":
            return failed_result(
                request=request,
                provider=self.spec.id,
                error=f"grant {request.grant.id} is a {request.grant.kind} grant, not a filesystem grant",
                impact="this grant does not authorise querying logs",
                kind="permission_denied",
                exit_status="denied",
            )

        since_raw = request.args.get("since")
        until_raw = request.args.get("until")
        limit_raw = request.args.get("limit")

        since_dt = _parse_iso(since_raw)
        until_dt = _parse_iso(until_raw)
        if since_dt is None or until_dt is None:
            return failed_result(
                request=request,
                provider=self.spec.id,
                error="log.query requires valid ISO-8601 `since` and `until` timestamps",
                impact="unbounded event queries are refused by policy",
                kind="permission_denied",
                exit_status="denied",
            )
        if since_dt > until_dt:
            return failed_result(
                request=request,
                provider=self.spec.id,
                error="`since` must be earlier than or equal to `until`",
                impact="invalid time range refused before querying SQLite",
                kind="permission_denied",
                exit_status="denied",
            )
        if not isinstance(limit_raw, int) or isinstance(limit_raw, bool) or limit_raw < 1 or limit_raw > self.max_limit:
            return failed_result(
                request=request,
                provider=self.spec.id,
                error=f"log.query `limit` must be an integer between 1 and {self.max_limit}",
                impact="unbounded row limits are refused by policy",
                kind="permission_denied",
                exit_status="denied",
            )

        db_path = self._resolve_db_path(request.grant.resource)
        store_cls = self.event_store_cls if self.event_store_cls is not None else _resolve_event_store_class()
        if db_path is None or (store_cls is None and not db_path.is_file()):
            return failed_result(
                request=request,
                provider=self.spec.id,
                error=f"Layer 1 SQLite events database not found at {db_path}",
                impact="the Layer 1 event store is unavailable, so no queried events were produced",
                kind="unreachable",
                exit_status="failed",
            )

        src_ip = request.args.get("src_ip")
        host = request.args.get("host")
        pinned = (self.pinned_host or "").strip()
        if pinned:
            # An alert investigation is scoped to one host alias. A model-chosen `host` must not move
            # the query to a different host's events; with no `host` the query is pinned to the alias.
            if host not in (None, "") and str(host) != pinned:
                return failed_result(
                    request=request,
                    provider=self.spec.id,
                    error=f"`host` {str(host)!r} does not match the alert\'s scoped host alias {pinned!r}",
                    impact="a log query outside the granted target was refused before querying SQLite",
                    kind="permission_denied",
                    exit_status="denied",
                )
            host = pinned
        category = request.args.get("category")
        action = request.args.get("action")
        user = request.args.get("user")
        text = request.args.get("text") or request.args.get("search")
        deduplicate = bool(request.args.get("deduplicate", True))

        if store_cls is not None and db_path.is_file() and _has_foreign_events_table(db_path):
            store_cls = None

        try:
            if store_cls is not None:
                rows, total_matched = self._execute_via_event_store(
                    store_cls,
                    db_path,
                    # EventStore.query takes timezone-aware datetimes; a naive value is UTC.
                    start=since_dt if since_dt.tzinfo else since_dt.replace(tzinfo=UTC),
                    end=until_dt if until_dt.tzinfo else until_dt.replace(tzinfo=UTC),
                    limit=limit_raw,
                    host=str(host) if host else None,
                    text=str(text) if text else None,
                    action=str(action) if action else None,
                    src_ip=str(src_ip) if src_ip else None,
                    user=str(user) if user else None,
                    category=str(category) if category else None,
                )
            else:
                rows, total_matched = self._execute_sqlite_fallback(
                    db_path,
                    since=str(since_raw),
                    until=str(until_raw),
                    limit=limit_raw,
                    src_ip=str(src_ip) if src_ip else None,
                    host=str(host) if host else None,
                    category=str(category) if category else None,
                    action=str(action) if action else None,
                    user=str(user) if user else None,
                    search=str(text) if text else None,
                )
        except Exception as exc:  # noqa: BLE001
            return failed_result(
                request=request,
                provider=self.spec.id,
                error=f"Event store query failed: {exc}",
                impact="Layer 1 event store could not be read",
                kind="provider_failure",
            )

        normalised = [_normalise_row(row) for row in rows]
        truncated = total_matched > len(normalised)
        if deduplicate:
            events_out, folded = _deduplicate_events(normalised)
        else:
            events_out = [
                {
                    **ev,
                    "count": 1,
                    "first_seen": ev["timestamp"],
                    "last_seen": ev["timestamp"],
                    "event_ids": [ev["event_id"]],
                    "raw_hashes": [ev["raw_sha256"]] if ev["raw_sha256"] else [],
                }
                for ev in normalised
            ]
            folded = 0

        payload = {
            "query": {
                "since": str(since_raw),
                "until": str(until_raw),
                "limit": limit_raw,
                "src_ip": src_ip,
                "host": host,
                "category": category,
                "action": action,
                "user": user,
                "text": text,
                "deduplicate": deduplicate,
            },
            "total_matched": total_matched,
            "returned_rows": len(normalised),
            "deduplicated_rows": len(events_out),
            "folded_duplicates": folded,
            "truncated": truncated,
            "events": events_out,
        }
        result = ProviderResult(
            provider=self.spec.id,
            capability=request.capability,
            exit_status="completed",
            stdout=canonical_json(payload).encode("utf-8"),
            media_type=MEDIA_TYPE,
            structured=payload,
            provider_version="event-store-log-query-2" if store_cls is not None else "sqlite-log-query-1",
        )
        if not events_out:
            result.gaps.append(
                make_gap(
                    request=request,
                    kind="empty_result",
                    impact="bounded log.query returned zero matching events in the requested window",
                    scope={"since": str(since_raw), "until": str(until_raw)},
                )
            )
        elif truncated:
            result.gaps.append(
                make_gap(
                    request=request,
                    kind="partial_coverage",
                    impact=(
                        f"log.query matched {total_matched} events but returned the bounded limit "
                        f"of {limit_raw}; narrow the time window or filter to inspect the rest"
                    ),
                    scope={"total_matched": total_matched, "limit": limit_raw},
                )
            )
        return result

    def _resolve_db_path(self, grant_resource: str) -> Path | None:
        if self.db_path is not None:
            return Path(self.db_path)
        if isinstance(grant_resource, str) and grant_resource.startswith("fs:"):
            root = Path(grant_resource[len("fs:") :].strip())
            candidate = root / "events.sqlite"
            if candidate.is_file():
                return candidate
        return None

    @staticmethod
    def _execute_via_event_store(
        store_cls: Any,
        db_path: Path,
        *,
        start: datetime,
        end: datetime,
        limit: int,
        host: str | None,
        text: str | None,
        action: str | None,
        src_ip: str | None,
        user: str | None,
        category: str | None,
    ) -> tuple[list[dict[str, Any]], int]:
        """Delegate directly to Layer 1's ``EventStore(db_path, read_only=True).query(...)``."""
        store = store_cls(db_path, read_only=True)
        try:
            raw_result = store.query(
                start=start,
                end=end,
                limit=limit,
                host=host,
                text=text,
                action=action,
                src_ip=src_ip,
                user=user,
                category=category,
            )
        finally:
            close_fn = getattr(store, "close", None)
            if callable(close_fn):
                close_fn()

        total: int | None = None
        items: Iterable[Any]
        if isinstance(raw_result, tuple) and len(raw_result) == 2:
            items, total_raw = raw_result
            total = int(total_raw)
        elif isinstance(raw_result, dict) and "events" in raw_result:
            items = raw_result["events"]
            total = int(raw_result.get("total", len(items)))
        else:
            items = raw_result or []

        rows: list[dict[str, Any]] = []
        for item in items:
            if isinstance(item, dict):
                rows.append(item)
            elif hasattr(item, "model_dump"):
                rows.append(item.model_dump(mode="json", by_alias=True))
            elif hasattr(item, "__dict__"):
                rows.append(dict(item.__dict__))

        rows = rows[:limit]
        return rows, total if total is not None else len(rows)

    def _execute_sqlite_fallback(
        self,
        db_path: Path,
        *,
        since: str,
        until: str,
        limit: int,
        src_ip: str | None,
        host: str | None,
        category: str | None,
        action: str | None,
        user: str | None,
        search: str | None,
    ) -> tuple[list[dict[str, Any]], int]:
        with _open_readonly(db_path) as con:
            cols = _table_columns(con, "events")
            if not cols:
                raise sqlite3.OperationalError("table `events` does not exist")

            ts_col = "timestamp" if "timestamp" in cols else ("ts" if "ts" in cols else None)
            if ts_col is None:
                raise sqlite3.OperationalError("table `events` has no timestamp column")

            clauses: list[str] = [f"e.{ts_col} >= ?", f"e.{ts_col} <= ?"]
            params: list[Any] = [since, until]

            if src_ip and "src_ip" in cols:
                clauses.append("e.src_ip = ?")
                params.append(src_ip)
            if host:
                if "host" in cols:
                    clauses.append("e.host = ?")
                    params.append(host)
                elif "host_alias" in cols:
                    clauses.append("e.host_alias = ?")
                    params.append(host)
            if category and "category" in cols:
                clauses.append("e.category = ?")
                params.append(category)
            if action and "action" in cols:
                clauses.append("e.action = ?")
                params.append(action)
            if user:
                if "user_name" in cols:
                    clauses.append("e.user_name = ?")
                    params.append(user)
                elif "user" in cols:
                    clauses.append("e.user = ?")
                    params.append(user)

            join_sql = ""
            if search:
                if _has_fts(con) and "rowid" not in search.lower():
                    join_sql = " JOIN events_fts f ON f.rowid = e.rowid"
                    clauses.append("events_fts MATCH ?")
                    params.append(_fts5_quote(search))
                elif "message" in cols:
                    clauses.append("e.message LIKE ?")
                    params.append(f"%{search}%")

            where_sql = " AND ".join(clauses)
            count_sql = f"SELECT COUNT(*) FROM events e{join_sql} WHERE {where_sql}"
            (total_matched,) = con.execute(count_sql, params).fetchone()

            select_sql = (
                f"SELECT e.* FROM events e{join_sql} WHERE {where_sql} "
                f"ORDER BY e.{ts_col} ASC LIMIT ?"
            )
            fetched = con.execute(select_sql, [*params, limit]).fetchall()
            return [dict(row) for row in fetched], int(total_matched)


def parse_log_query_json(
    data: bytes,
    *,
    execution: ProviderExecution,
    run_id: str,
    trust_class: TrustClass = "local_tool",
    artifact_digest: str | None = None,
    evidence_of: Callable[[int, int], list[EvidenceRef]] | None = None,
    target: str | None = None,
) -> ParseResult:
    """Turn ``native:log_query`` JSON output into evidence-bound observations citing ECS IDs & hashes."""
    ctx = ParseContext(
        data=bytes(data),
        media_type=MEDIA_TYPE,
        run_id=run_id,
        execution=execution,
        parser_name=PARSER_NAME,
        parser_version=PARSER_VERSION,
        trust_class=trust_class,
        artifact_digest=artifact_digest,
        evidence_of=evidence_of,
        target=target,
    )
    host = target or "unknown"
    try:
        payload = json.loads(ctx.data.decode("utf-8") or "{}")
    except (UnicodeDecodeError, json.JSONDecodeError):
        return ParseResult(observations=[], gaps=[])

    events = payload.get("events") or []
    observations: list[Observation] = []
    gaps: list[EvidenceGap] = []

    span_end = len(ctx.data)
    all_event_ids: list[str] = []
    all_raw_hashes: list[str] = []
    for ev in events:
        if not isinstance(ev, dict):
            continue
        for eid in ev.get("event_ids") or ([ev["event_id"]] if ev.get("event_id") else []):
            if eid and eid not in all_event_ids:
                all_event_ids.append(str(eid))
        for rh in ev.get("raw_hashes") or ([ev["raw_sha256"]] if ev.get("raw_sha256") else []):
            if rh and rh not in all_raw_hashes:
                all_raw_hashes.append(str(rh))

    observations.append(
        ctx.observe(
            "log_query",
            {
                "target": host,
                "query": payload.get("query") or {},
                "total_matched": int(payload.get("total_matched") or 0),
                "returned_rows": int(payload.get("returned_rows") or 0),
                "deduplicated_rows": int(payload.get("deduplicated_rows") or 0),
                "folded_duplicates": int(payload.get("folded_duplicates") or 0),
                "truncated": bool(payload.get("truncated")),
                "event_ids": all_event_ids[:50],
                "raw_hashes": all_raw_hashes[:50],
            },
            byte_start=0,
            byte_end=span_end,
            taint="T2",
            locator="log.query result summary",
        )
    )

    http_suspicious = 0
    http_total = 0
    http_reasons_count: dict[str, int] = {}
    http_auth_failures_by_ip: dict[str, int] = {}
    http_404_by_ip: dict[str, int] = {}
    http_event_ids: list[str] = []
    http_raw_hashes: list[str] = []

    auth_failed_by_src: dict[str, int] = {}
    auth_success_sources: set[str] = set()
    auth_timestamps: list[str] = []
    auth_event_ids: list[str] = []
    auth_raw_hashes: list[str] = []

    for ev in events:
        if not isinstance(ev, dict):
            continue
        ev_bytes = canonical_json(ev).encode("utf-8")
        pos = ctx.data.find(ev_bytes)
        b_start = pos if pos >= 0 else 0
        b_end = pos + len(ev_bytes) if pos >= 0 else span_end

        ev_id = str(ev.get("event_id") or "")
        ev_ids = [str(x) for x in (ev.get("event_ids") or ([ev_id] if ev_id else [])) if x]
        raw_sha256 = str(ev.get("raw_sha256") or ev.get("raw_hash") or "")
        raw_hashes = [str(x) for x in (ev.get("raw_hashes") or ([raw_sha256] if raw_sha256 else [])) if x]
        aegis_trust = str(ev.get("aegis_trust") or "T3").upper()
        obs_taint = "T3" if aegis_trust == "T3" else "T2"
        t3_fields = list(ev.get("t3_fields") or [])
        t3_values = list(ev.get("t3_values") or [])

        ev_host = str(ev.get("host") or host)
        src_ip = str(ev.get("src_ip") or "")
        path = str(ev.get("path") or "")
        agent = str(ev.get("user_agent") or "")
        message = str(ev.get("original") or ev.get("message") or "")
        category = str(ev.get("category") or "").lower()
        action = str(ev.get("action") or "").lower()
        outcome = str(ev.get("outcome") or "").lower()
        status_code = int(ev.get("status") or 0)
        count = int(ev.get("count") or 1)
        locator = (
            f"event {ev_id} sha256:{raw_sha256[:16]}"
            if raw_sha256
            else f"event {ev_id}"
        )

        probe_parts = [path, agent, str(ev.get("user_name") or ""), message, *(str(v) for v in t3_values)]
        probe_text = " ".join(part for part in probe_parts if part)
        if probe_text:
            found_inj, inj_gap = injection_observations(
                ctx,
                text=probe_text,
                source="log-query-event",
                byte_start=b_start,
                byte_end=b_end,
                target=ev_host,
                authorised={host, ev_host},
            )
            observations.extend(found_inj)
            if inj_gap is not None:
                gaps.append(inj_gap)

        if path or category in {"web", "web_attack", "http"} or action.startswith("http"):
            http_total += count
            for eid in ev_ids:
                if eid not in http_event_ids:
                    http_event_ids.append(eid)
            for rh in raw_hashes:
                if rh not in http_raw_hashes:
                    http_raw_hashes.append(rh)

            reasons = http_reasons(path or message, agent)
            if reasons:
                http_suspicious += count
                for r in reasons:
                    http_reasons_count[r] = http_reasons_count.get(r, 0) + count
            if status_code in {401, 403} and _AUTH_PATHS.search(path):
                http_auth_failures_by_ip[src_ip or "unknown"] = (
                    http_auth_failures_by_ip.get(src_ip or "unknown", 0) + count
                )
            if status_code == 404:
                http_404_by_ip[src_ip or "unknown"] = http_404_by_ip.get(src_ip or "unknown", 0) + count

            observations.append(
                ctx.observe(
                    "http_event",
                    {
                        "target": ev_host,
                        "src_ip": src_ip or "unknown",
                        "method": str(ev.get("method") or "GET"),
                        "path": clamp_text(path or message, 500),
                        "status": status_code,
                        "timestamp": str(ev.get("timestamp") or ""),
                        "suspicious": bool(reasons),
                        "reasons": reasons,
                        "probe_shaped": bool(set(reasons) & STRUCTURAL_REASONS),
                        "user_agent": clamp_text(agent, 200),
                        "event_id": ev_id,
                        "event_ids": ev_ids,
                        "raw_sha256": raw_sha256,
                        "raw_hashes": raw_hashes,
                        "aegis_trust": aegis_trust,
                        "t3_fields": t3_fields,
                    },
                    byte_start=b_start,
                    byte_end=b_end,
                    taint=obs_taint,  # type: ignore[arg-type]
                    locator=locator,
                )
            )
        elif (
            category in {"auth", "authentication"}
            or action.startswith("ssh")
            or "failed password" in message.lower()
            or "accepted password" in message.lower()
        ):
            ts = str(ev.get("timestamp") or "")
            if ts:
                auth_timestamps.append(ts)
            for eid in ev_ids:
                if eid not in auth_event_ids:
                    auth_event_ids.append(eid)
            for rh in raw_hashes:
                if rh not in auth_raw_hashes:
                    auth_raw_hashes.append(rh)

            is_fail = outcome == "failure" or "failed" in message.lower() or "fail" in action
            is_ok = outcome == "success" or "accepted" in message.lower() or "success" in action
            if is_fail and src_ip:
                auth_failed_by_src[src_ip] = auth_failed_by_src.get(src_ip, 0) + count
            if is_ok and src_ip:
                auth_success_sources.add(src_ip)
            observations.append(
                ctx.observe(
                    "auth_event",
                    {
                        "target": ev_host,
                        "event": "failed" if is_fail else ("accepted" if is_ok else "other"),
                        "src_ip": src_ip or "unknown",
                        "user": str(ev.get("user_name") or "unknown"),
                        "outcome": "failure" if is_fail else ("success" if is_ok else "unknown"),
                        "timestamp": ts,
                        "event_id": ev_id,
                        "event_ids": ev_ids,
                        "raw_sha256": raw_sha256,
                        "raw_hashes": raw_hashes,
                        "aegis_trust": aegis_trust,
                        "t3_fields": t3_fields,
                    },
                    byte_start=b_start,
                    byte_end=b_end,
                    taint=obs_taint,  # type: ignore[arg-type]
                    locator=locator,
                )
            )

    if http_total > 0:
        top_auth_src = (
            max(sorted(http_auth_failures_by_ip), key=lambda ip: http_auth_failures_by_ip[ip])
            if http_auth_failures_by_ip
            else ""
        )
        auth_failures = http_auth_failures_by_ip.get(top_auth_src, 0)
        top_404_src = (
            max(sorted(http_404_by_ip), key=lambda ip: http_404_by_ip[ip])
            if http_404_by_ip
            else ""
        )
        http_404_count = http_404_by_ip.get(top_404_src, 0)
        observations.append(
            ctx.observe(
                "http_summary",
                {
                    "target": host,
                    "total_requests": http_total,
                    "suspicious_requests": http_suspicious,
                    "reason_counts": http_reasons_count,
                    "campaign_detected": http_suspicious >= 5,
                    "auth_failures": auth_failures,
                    "auth_burst_detected": auth_failures >= HTTP_AUTH_BURST_THRESHOLD,
                    "top_auth_source": top_auth_src,
                    "http_404_count": http_404_count,
                    "top_404_source": top_404_src,
                    "http_404_burst_detected": http_404_count >= HTTP_404_BURST_THRESHOLD,
                    "event_ids": http_event_ids[:50],
                    "raw_hashes": http_raw_hashes[:50],
                },
                byte_start=0,
                byte_end=span_end,
                taint="T2",
                locator="log.query http rollup",
            )
        )

    if auth_failed_by_src or auth_success_sources:
        top_src = max(sorted(auth_failed_by_src), key=lambda ip: auth_failed_by_src[ip]) if auth_failed_by_src else ""
        top_failures = auth_failed_by_src.get(top_src, 0)
        burst = top_failures >= 5
        window = (
            f"{min(auth_timestamps)}..{max(auth_timestamps)}"
            if auth_timestamps
            else "queried-window"
        )
        observations.append(
            ctx.observe(
                "auth_summary",
                {
                    "target": host,
                    "failed_logins": sum(auth_failed_by_src.values()),
                    "successful_logins": len(auth_success_sources),
                    "distinct_sources": len(set(auth_failed_by_src) | auth_success_sources),
                    "top_source": top_src,
                    "top_source_failures": top_failures,
                    "window": window,
                    "burst_detected": burst,
                    "success_after_burst": bool(burst and top_src in auth_success_sources),
                    "event_ids": auth_event_ids[:50],
                    "raw_hashes": auth_raw_hashes[:50],
                },
                byte_start=0,
                byte_end=span_end,
                taint="T2",
                locator="log.query auth rollup",
            )
        )

    return ParseResult(observations=observations, gaps=gaps)
