"""Bounded, read-only SQLite ``log.query`` provider for Layer 1's event store (D28, Issue #11)."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from harness.models import (
    EvidenceGap,
    EvidenceRef,
    Observation,
    ProviderExecution,
    ProviderSpec,
    TrustClass,
)
from harness.parsers.nginx_access import STRUCTURAL_REASONS, _reasons as http_reasons
from harness.parsers.registry import ParseContext, ParseResult, injection_observations
from harness.providers.base import ProviderRequest, ProviderResult, failed_result, make_gap
from harness.util import canonical_json, clamp_text, new_id, strip_control_chars

MEDIA_TYPE = "application/vnd.harness.log_query+json"
PARSER_NAME = "log_query_json"
PARSER_VERSION = "0.1.0"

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


def _normalise_row(raw: dict[str, Any]) -> dict[str, Any]:
    body: dict[str, Any] = {}
    for body_key in ("body_json", "body", "payload"):
        val = raw.get(body_key)
        if isinstance(val, str) and val.strip():
            try:
                parsed = json.loads(val)
                if isinstance(parsed, dict):
                    body = parsed
                    break
            except json.JSONDecodeError:
                pass

    def _pick(*keys: str, default: Any = "") -> Any:
        for k in keys:
            if k in raw and raw[k] not in (None, ""):
                return raw[k]
            if k in body and body[k] not in (None, ""):
                return body[k]
        return default

    return {
        "event_id": str(_pick("id", "event_id", default=new_id("ev"))),
        "timestamp": str(_pick("timestamp", "@timestamp", "ts", default="")),
        "host": str(_pick("host", "host_alias", "target", default="")),
        "source": str(_pick("source", "log_source", default="")),
        "category": str(_pick("category", "event_category", default="")),
        "outcome": str(_pick("outcome", "event_outcome", default="")),
        "src_ip": str(_pick("src_ip", "source_ip", default="")),
        "user_name": str(_pick("user_name", "user", "username", default="")),
        "method": str(_pick("method", "http_method", default="")),
        "path": str(_pick("path", "url_path", default="")),
        "status": int(_pick("status", "http_status", default=0) or 0),
        "user_agent": str(_pick("user_agent", "agent", default="")),
        "message": clamp_text(strip_control_chars(str(_pick("message", "raw", default=""))), 500),
        "raw_hash": str(_pick("raw_hash", "raw_record_hash", default="")),
    }


def _deduplicate_events(events: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    grouped: dict[tuple[Any, ...], dict[str, Any]] = {}
    order: list[tuple[Any, ...]] = []
    folded = 0
    for ev in events:
        key = (
            ev["source"],
            ev["category"],
            ev["src_ip"],
            ev["user_name"],
            ev["method"],
            ev["path"],
            ev["status"],
            ev["message"],
        )
        existing = grouped.get(key)
        if existing is None:
            entry = {
                **ev,
                "count": 1,
                "first_seen": ev["timestamp"],
                "last_seen": ev["timestamp"],
                "event_ids": [ev["event_id"]],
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
            if len(existing["event_ids"]) < 50:
                existing["event_ids"].append(ev["event_id"])
    return [grouped[k] for k in order], folded


@dataclass
class LogQueryProvider:
    """Bounded read-only provider over Layer 1's SQLite WAL/FTS5 ``events`` database."""

    db_path: Path | None = None
    max_limit: int = MAX_QUERY_LIMIT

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
                "(requires since, until, and limit)."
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
        if db_path is None or not db_path.is_file():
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
        category = request.args.get("category")
        search = request.args.get("search")
        deduplicate = bool(request.args.get("deduplicate", True))

        try:
            rows, total_matched = self._execute_query(
                db_path,
                since=str(since_raw),
                until=str(until_raw),
                limit=limit_raw,
                src_ip=str(src_ip) if src_ip else None,
                host=str(host) if host else None,
                category=str(category) if category else None,
                search=str(search) if search else None,
            )
        except sqlite3.Error as exc:
            return failed_result(
                request=request,
                provider=self.spec.id,
                error=f"SQLite query failed: {exc}",
                impact="Layer 1 event store could not be read",
                kind="provider_failure",
            )

        normalised = [_normalise_row(row) for row in rows]
        truncated = total_matched > len(normalised)
        if deduplicate:
            events_out, folded = _deduplicate_events(normalised)
        else:
            events_out = [
                {**ev, "count": 1, "first_seen": ev["timestamp"], "last_seen": ev["timestamp"], "event_ids": [ev["event_id"]]}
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
                "search": search,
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
            provider_version="sqlite-log-query-1",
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

    def _execute_query(
        self,
        db_path: Path,
        *,
        since: str,
        until: str,
        limit: int,
        src_ip: str | None,
        host: str | None,
        category: str | None,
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

            join_sql = ""
            if search:
                if _has_fts(con) and "rowid" not in search.lower():
                    join_sql = " JOIN events_fts f ON f.rowid = e.rowid"
                    clauses.append("events_fts MATCH ?")
                    params.append(search)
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
    """Turn ``native:log_query`` JSON output into evidence-bound observations."""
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
                "event_ids": [ev.get("event_id") for ev in events if isinstance(ev, dict)][:50],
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
    auth_failed_by_src: dict[str, int] = {}
    auth_success_sources: set[str] = set()
    auth_timestamps: list[str] = []

    for ev in events:
        if not isinstance(ev, dict):
            continue
        ev_bytes = canonical_json(ev).encode("utf-8")
        pos = ctx.data.find(ev_bytes)
        b_start = pos if pos >= 0 else 0
        b_end = pos + len(ev_bytes) if pos >= 0 else span_end

        ev_host = str(ev.get("host") or host)
        src_ip = str(ev.get("src_ip") or "")
        path = str(ev.get("path") or "")
        agent = str(ev.get("user_agent") or "")
        message = str(ev.get("message") or "")
        category = str(ev.get("category") or "").lower()
        outcome = str(ev.get("outcome") or "").lower()
        count = int(ev.get("count") or 1)

        probe_text = " ".join(part for part in (path, agent, str(ev.get("user_name") or ""), message) if part)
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

        if path or category in {"web", "web_attack", "http"}:
            http_total += count
            reasons = http_reasons(path or message, agent)
            if reasons:
                http_suspicious += count
                for r in reasons:
                    http_reasons_count[r] = http_reasons_count.get(r, 0) + count
            observations.append(
                ctx.observe(
                    "http_event",
                    {
                        "target": ev_host,
                        "src_ip": src_ip or "unknown",
                        "method": str(ev.get("method") or "GET"),
                        "path": clamp_text(path or message, 500),
                        "status": int(ev.get("status") or 0),
                        "timestamp": str(ev.get("timestamp") or ""),
                        "suspicious": bool(reasons),
                        "reasons": reasons,
                        "probe_shaped": bool(set(reasons) & STRUCTURAL_REASONS),
                        "user_agent": clamp_text(agent, 200),
                    },
                    byte_start=b_start,
                    byte_end=b_end,
                    taint="T2",
                    locator=f"event {ev.get('event_id', '')}",
                )
            )
        elif category in {"auth", "authentication"} or "failed password" in message.lower() or "accepted password" in message.lower():
            ts = str(ev.get("timestamp") or "")
            if ts:
                auth_timestamps.append(ts)
            is_fail = outcome == "failure" or "failed" in message.lower()
            is_ok = outcome == "success" or "accepted" in message.lower()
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
                    },
                    byte_start=b_start,
                    byte_end=b_end,
                    taint="T2",
                    locator=f"event {ev.get('event_id', '')}",
                )
            )

    if http_total > 0:
        observations.append(
            ctx.observe(
                "http_summary",
                {
                    "target": host,
                    "total_requests": http_total,
                    "suspicious_requests": http_suspicious,
                    "reason_counts": http_reasons_count,
                    "campaign_detected": http_suspicious >= 5,
                    "auth_failures": 0,
                    "auth_burst_detected": False,
                    "top_auth_source": "",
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
                },
                byte_start=0,
                byte_end=span_end,
                taint="T2",
                locator="log.query auth rollup",
            )
        )

    return ParseResult(observations=observations, gaps=gaps)
