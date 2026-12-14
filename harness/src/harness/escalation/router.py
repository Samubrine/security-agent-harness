"""Stage A — Fail-closed signed-scope check, 0-token deterministic skill router,
and serial deduplicated alert triage queue (D28, D31, Issue #11).
"""

from __future__ import annotations

import ipaddress
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Literal

from harness.analysers.rules import corroboration_rules_for
from harness.escalation.models import SiemAlertPayload
from harness.models import ScopeFile
from harness.util import strip_control_chars, utcnow

SkillName = Literal["port_scan", "log_analysis", "version_check", "entry_point"]

#: Explicit 0-token skill routing table for Layer 1's inline SIEM rules (PR #18).
#: Values are (preferred_skill_when_net_and_log, fallback_skill_when_log_only).
LAYER1_RULE_ROUTES: dict[str, tuple[SkillName, SkillName]] = {
    "NGINX-SQLI-001": ("entry_point", "log_analysis"),
    "NGINX-XSS-001": ("entry_point", "log_analysis"),
    "NGINX-CMDI-001": ("entry_point", "log_analysis"),
    "NGINX-TRAV-001": ("entry_point", "log_analysis"),
    "NGINX-PROBE-001": ("entry_point", "log_analysis"),
    "NGINX-404-001": ("log_analysis", "log_analysis"),
    "NGINX-SENS-001": ("entry_point", "log_analysis"),
    "SIEM-SSH-001": ("entry_point", "log_analysis"),
    "SIEM-SSH-002": ("entry_point", "log_analysis"),
    "SIEM-AUTH-010": ("log_analysis", "log_analysis"),
    "SIEM-AUTH-011": ("log_analysis", "log_analysis"),
    "SIEM-AUTH-012": ("log_analysis", "log_analysis"),
    "NGINX-SCAN-001": ("entry_point", "log_analysis"),
    "SIEM-INJ-001": ("log_analysis", "log_analysis"),
    "SIEM-DRIFT-001": ("port_scan", "log_analysis"),
    "SIEM-DRIFT-002": ("version_check", "log_analysis"),
    "SIEM-COLL-001": ("log_analysis", "log_analysis"),
}

_WEB_AUTH_KEYWORDS = (
    "ssh",
    "auth",
    "login",
    "brute",
    "password",
    "http",
    "nginx",
    "web",
    "sqli",
    "sql",
    "xss",
    "cmd",
    "command",
    "traversal",
    "dvwa",
    "juice",
)
_DRIFT_KEYWORDS = ("patch", "version", "drift", "inventory", "cmdb", "outdated")
_PORT_KEYWORDS = ("port", "nmap", "scan", "cve", "service", "banner", "open")


@dataclass(frozen=True)
class RouteDecision:
    in_scope: bool
    skill: SkillName | None
    target_alias: str | None
    net_alias: str | None
    log_alias: str | None
    log_files: tuple[str, ...]
    objective: str
    reason: str
    grant_aliases: tuple[str, ...] = field(default_factory=tuple)
    corroboration_rules: tuple[str, ...] = field(default_factory=tuple)


_UNTRUSTED_TAG_RE = re.compile(r"</?untrusted[-A-Za-z0-9_]*\s*/?>", re.IGNORECASE)


def _bound_inline(text: str, limit: int) -> str:
    """Bound single-line text strictly to `limit` characters without inserting newlines."""
    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    if limit <= 3:
        return text[:limit]
    return text[: limit - 3].rstrip() + "..."


def _valid_ip_literal(value: str | None) -> str | None:
    """Return a normalised IP literal if `value` parses as IPv4/IPv6, else None."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def _sanitise(text: str, limit: int = 120) -> str:
    cleaned = strip_control_chars(text)
    for tag in ("<run_digest>", "</run_digest>", "<capability_catalogue>", "</capability_catalogue>"):
        cleaned = cleaned.replace(tag, "")
    cleaned = _UNTRUSTED_TAG_RE.sub("", cleaned)
    return _bound_inline(" ".join(cleaned.split()), limit)


def _fs_aliases(scope: ScopeFile) -> list[str]:
    return sorted(alias for alias, res in scope.aliases.items() if res.startswith("fs:"))


def route_alert(alert: SiemAlertPayload, scope: ScopeFile) -> RouteDecision:
    """Deterministically validate scope membership and pick the minimum-sufficient skill (0 tokens)."""
    net_map = {alias: res for alias, res in scope.aliases.items() if res.startswith("net:")}
    fs_map = {alias: res for alias, res in scope.aliases.items() if res.startswith("fs:")}

    host_alias = alert.target.host_alias
    if host_alias not in scope.aliases:
        return RouteDecision(
            in_scope=False,
            skill=None,
            target_alias=None,
            net_alias=None,
            log_alias=None,
            log_files=(),
            objective="",
            reason=(
                f"target host_alias {host_alias!r} is not authorised by signed scope "
                f"{scope.scope_id!r}"
            ),
        )

    requested_log_alias = alert.evidence_context.log_alias
    if requested_log_alias is not None and requested_log_alias not in fs_map:
        return RouteDecision(
            in_scope=False,
            skill=None,
            target_alias=None,
            net_alias=None,
            log_alias=None,
            log_files=(),
            objective="",
            reason=(
                f"evidence_context.log_alias {requested_log_alias!r} is not an authorised "
                f"filesystem alias in signed scope {scope.scope_id!r}"
            ),
        )

    net_alias = host_alias if host_alias in net_map else None
    if requested_log_alias is not None:
        log_alias: str | None = requested_log_alias
    elif host_alias in fs_map:
        log_alias = host_alias
    else:
        fs_list = _fs_aliases(scope)
        log_alias = fs_list[0] if fs_list else None

    category = alert.rule.category
    rule_id_upper = alert.rule.id.strip().upper()
    corroboration_rules = corroboration_rules_for(rule_id_upper)
    signal_text = " ".join(
        part.lower()
        for part in (
            alert.rule.name,
            alert.rule.id,
            alert.target.service_hint or "",
            alert.evidence_context.log_file or "",
        )
        if part
    )

    skill: SkillName
    if rule_id_upper in LAYER1_RULE_ROUTES:
        preferred_skill, log_only_skill = LAYER1_RULE_ROUTES[rule_id_upper]
        if preferred_skill == "log_analysis" and log_alias is not None:
            skill = "log_analysis"
        elif net_alias is not None and log_alias is not None:
            skill = preferred_skill
        elif log_alias is not None:
            skill = log_only_skill
        else:
            skill = "port_scan"
    elif category == "policy_drift" or (category is None and any(k in signal_text for k in _DRIFT_KEYWORDS)):
        if net_alias is not None:
            skill = "version_check"
        elif log_alias is not None:
            skill = "log_analysis"
        else:
            skill = "port_scan"
    elif category in {"port_scan", "service_anomaly", "vulnerability"}:
        skill = "port_scan" if net_alias is not None else "log_analysis"
    elif category in {"authentication", "web_attack"}:
        if net_alias is not None and log_alias is not None:
            if alert.target.port_hint is None and alert.target.service_hint is None and "404" in signal_text:
                skill = "log_analysis"
            else:
                skill = "entry_point"
        elif log_alias is not None:
            skill = "log_analysis"
        else:
            skill = "port_scan"
    else:
        if any(k in signal_text for k in _WEB_AUTH_KEYWORDS):
            if net_alias is not None and log_alias is not None:
                skill = "entry_point"
            elif log_alias is not None:
                skill = "log_analysis"
            else:
                skill = "port_scan"
        elif any(k in signal_text for k in _PORT_KEYWORDS) and net_alias is not None:
            skill = "port_scan"
        elif net_alias is not None and log_alias is not None:
            skill = "entry_point"
        elif log_alias is not None:
            skill = "log_analysis"
        else:
            skill = "port_scan"

    if skill == "log_analysis":
        primary_target = log_alias or host_alias
        grant_aliases = (primary_target,)
    elif skill in {"port_scan", "version_check"}:
        primary_target = net_alias or host_alias
        grant_aliases = (primary_target,)
    else:
        primary_target = net_alias or host_alias
        aliases: list[str] = []
        if net_alias:
            aliases.append(net_alias)
        if log_alias and log_alias not in aliases:
            aliases.append(log_alias)
        grant_aliases = tuple(aliases)

    log_files: tuple[str, ...] = (
        (alert.evidence_context.log_file,) if alert.evidence_context.log_file else ()
    )

    rule_id = _sanitise(alert.rule.id, 48)
    rule_name = _sanitise(alert.rule.name, 100)
    safe_host = _sanitise(host_alias, 64)
    src_ip = _valid_ip_literal(alert.actor.src_ip) if alert.actor else None
    src_part = f" from {src_ip}" if src_ip else ""
    log_part = f" in {_sanitise(alert.evidence_context.log_file, 64)}" if alert.evidence_context.log_file else ""
    objective = _bound_inline(
        f"Investigate {rule_id} ({rule_name}) on {safe_host}{src_part}{log_part} and verify with artifacts.",
        300,
    )

    return RouteDecision(
        in_scope=True,
        skill=skill,
        target_alias=primary_target,
        net_alias=net_alias,
        log_alias=log_alias,
        log_files=log_files,
        objective=objective,
        reason=(
            f"deterministic 0-token route: rule={rule_id_upper} "
            f"category={category or 'inferred'} -> skill={skill}"
        ),
        grant_aliases=grant_aliases,
        corroboration_rules=corroboration_rules,
    )


class AlertTriageQueue:
    """Serial, deduplicated alert triage queue with an hourly run budget (D28 / O-R6)."""

    def __init__(self, db_path: Path, *, max_runs_per_hour: int = 30) -> None:
        self.db_path = Path(db_path)
        self.max_runs_per_hour = max(1, int(max_runs_per_hour))
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        # Autocommit mode: transactions are opened explicitly (BEGIN IMMEDIATE) so the
        # read-check-insert in `acquire` cannot interleave with another worker's.
        con = sqlite3.connect(str(self.db_path), timeout=10.0, isolation_level=None)
        con.execute("PRAGMA journal_mode=WAL")
        return con

    def _init_db(self) -> None:
        with self._connect() as con:
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS triage_queue (
                    alert_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    run_id TEXT,
                    enqueued_at TEXT NOT NULL,
                    finished_at TEXT
                )
                """
            )
            con.execute(
                "CREATE INDEX IF NOT EXISTS idx_triage_enqueued_at ON triage_queue(enqueued_at)"
            )

    def acquire(self, alert_id: str, *, now: datetime | None = None) -> tuple[bool, str]:
        when = now or utcnow()
        cutoff = (when - timedelta(hours=1)).isoformat()
        con = self._connect()
        try:
            # BEGIN IMMEDIATE takes the write lock before the duplicate/budget reads, so two
            # concurrent acquirers serialise instead of both passing the check.
            con.execute("BEGIN IMMEDIATE")
            try:
                row = con.execute(
                    "SELECT status, run_id FROM triage_queue WHERE alert_id = ?",
                    (alert_id,),
                ).fetchone()
                retry = False
                if row is not None:
                    status, run_id = row
                    if status != "failed":
                        con.execute("ROLLBACK")
                        return False, f"duplicate alert {alert_id!r} already recorded (status={status}, run_id={run_id})"
                    retry = True

                (recent_count,) = con.execute(
                    "SELECT COUNT(*) FROM triage_queue WHERE enqueued_at >= ? AND alert_id != ?",
                    (cutoff, alert_id),
                ).fetchone()
                if int(recent_count) >= self.max_runs_per_hour:
                    con.execute("ROLLBACK")
                    return (
                        False,
                        f"hourly triage budget exhausted ({recent_count}/{self.max_runs_per_hour} runs in last hour)",
                    )

                if retry:
                    con.execute(
                        "UPDATE triage_queue SET status = ?, run_id = NULL, enqueued_at = ?, finished_at = NULL "
                        "WHERE alert_id = ? AND status = 'failed'",
                        ("triaging", when.isoformat(), alert_id),
                    )
                else:
                    con.execute(
                        "INSERT INTO triage_queue(alert_id, status, run_id, enqueued_at) VALUES (?, ?, ?, ?)",
                        (alert_id, "triaging", None, when.isoformat()),
                    )
                con.execute("COMMIT")
            except BaseException:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                raise
        finally:
            con.close()
        return True, "acquired"

    def complete(self, alert_id: str, *, status: str, run_id: str | None = None, now: datetime | None = None) -> None:
        when = now or utcnow()
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            con.execute(
                "UPDATE triage_queue SET status = ?, run_id = ?, finished_at = ? WHERE alert_id = ?",
                (status, run_id, when.isoformat(), alert_id),
            )
            con.execute("COMMIT")
        finally:
            con.close()
