"""Turn an engine detection into a ``siem_alert_v1`` document (``docs/contracts``).

``SiemAlertV1`` mirrors the frozen JSON schema with ``extra="forbid"`` so a payload that would be
refused with ``422`` by Laravel is refused here first, before it is queued for sending. The
contract tests additionally validate built payloads against the schema file itself.

Everything copied out of a log line (excerpt, user, user agent) is T3 and is bounded and stripped
of control characters here; Layer 2 spotlights it again before any model sees it.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from harness.siem.events import iso
from harness.siem.rules import AlertChange
from harness.util import strip_control_chars

SCHEMA_VERSION = "1.0"
MAX_EXCERPT_LINES = 20
MAX_EXCERPT_CHARS = 2048

_ALIAS = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_LOG_FILE = re.compile(r"^[A-Za-z0-9._/-]{1,128}$")
_ALERT_ID = r"^[A-Za-z0-9._:-]{4,128}$"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AlertRule(_Strict):
    id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=200)
    category: Literal["authentication", "web_attack", "port_scan", "service_anomaly",
                      "vulnerability", "policy_drift", "other"] | None = None
    severity: Literal["info", "low", "medium", "high", "critical"]


class AlertTarget(_Strict):
    host_alias: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    ip: str | None = Field(default=None, max_length=64)
    service_hint: str | None = Field(default=None, max_length=64)
    port_hint: int | None = Field(default=None, ge=1, le=65535)


class AlertActor(_Strict):
    src_ip: str | None = Field(default=None, max_length=64)
    user: str | None = Field(default=None, max_length=128)
    user_agent: str | None = Field(default=None, max_length=512)


class AlertEvidence(_Strict):
    log_alias: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._-]{1,64}$")
    log_file: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._/-]{1,128}$")
    event_count: int | None = Field(default=None, ge=1)
    window_seconds: int | None = Field(default=None, ge=1)
    raw_excerpt: list[str] = Field(min_length=1, max_length=MAX_EXCERPT_LINES)


class SiemAlertV1(_Strict):
    schema_version: Literal["1.0"] = SCHEMA_VERSION
    alert_id: str = Field(pattern=_ALERT_ID)
    detected_at: str
    siem_source: str = Field(min_length=1, max_length=64)
    rule: AlertRule
    target: AlertTarget
    actor: AlertActor | None = None
    evidence_context: AlertEvidence
    metadata: dict[str, Any] | None = None

    def to_payload(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude_none=True)


def build_payload(
    change: AlertChange,
    *,
    siem_source: str = "aegis-siem",
    sensor: str | None = None,
    target_ip: str | None = None,
    detected_at: datetime | None = None,
) -> dict[str, Any]:
    """Build and validate the payload for a *new* alert."""
    rule = change.rule
    alert = change.alert
    trigger = change.trigger
    fields = dict(change.entity_fields)
    if trigger is not None:
        for key in ("source.ip", "user.name", "user_agent.original", "destination.port"):
            if key in trigger.fields:
                fields.setdefault(key, trigger.fields[key])

    excerpt = [
        _clean(hit.raw, MAX_EXCERPT_CHARS) for hit in change.hits[-MAX_EXCERPT_LINES:]
        if hit.raw.strip()
    ] or [_clean(f"{rule.id} matched {alert.count} event(s) for {alert.entity}", MAX_EXCERPT_CHARS)]

    port = fields.get("destination.port") or rule.port
    actor = AlertActor(
        src_ip=_clean(fields["source.ip"], 64) if fields.get("source.ip") else None,
        user=_clean(fields["user.name"], 128) if fields.get("user.name") else None,
        user_agent=(_clean(fields["user_agent.original"], 512)
                    if fields.get("user_agent.original") else None),
    )
    log_alias = trigger.log_alias if trigger is not None else None
    log_file = trigger.log_file if trigger is not None else None
    span = max(1, int(round(alert.last_seen - alert.first_seen)))
    window = rule.window_seconds if rule.type in {"window", "sequence"} else span

    model = SiemAlertV1(
        alert_id=alert.alert_id,
        detected_at=iso(detected_at or datetime.now(UTC)),
        siem_source=siem_source[:64],
        rule=AlertRule(id=rule.id, name=rule.name, category=rule.category,
                       severity=rule.severity),  # type: ignore[arg-type]
        target=AlertTarget(
            host_alias=safe_alias(alert.host),
            ip=target_ip,
            service_hint=rule.service,
            port_hint=int(port) if isinstance(port, int) and 1 <= port <= 65535 else None,
        ),
        actor=actor if actor.model_dump(exclude_none=True) else None,
        evidence_context=AlertEvidence(
            log_alias=log_alias if log_alias and _ALIAS.match(log_alias) else None,
            log_file=log_file if log_file and _LOG_FILE.match(log_file) and ".." not in log_file
            else None,
            event_count=max(1, alert.count),
            window_seconds=max(1, window),
            raw_excerpt=excerpt,
        ),
        metadata={
            "sensor": sensor or siem_source,
            "siem_rule_version": rule.version,
            "rule_type": rule.type,
            "entity": alert.entity,
            "first_seen": iso(datetime.fromtimestamp(alert.first_seen, UTC)),
            "last_seen": iso(datetime.fromtimestamp(alert.last_seen, UTC)),
            "event_ids": alert.event_ids[:MAX_EXCERPT_LINES * 2],
            "trust": "T3",
        },
    )
    return model.to_payload()


def safe_alias(value: str) -> str:
    """Coerce a host name into the contract's alias grammar (never empty)."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "-", value or "")[:64].strip("-")
    return cleaned or "unknown-host"


def _clean(value: Any, limit: int) -> str:
    text = strip_control_chars(str(value)).replace("\n", " ").strip()
    return text[:limit]
