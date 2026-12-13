"""Turn an engine detection into a ``siem_alert_v1`` document (``docs/contracts``).

The payload is validated through ``harness.contracts.SiemAlertPayload`` (``extra="forbid"``) so a
payload that Laravel would refuse with ``422`` is refused here first, before it is queued for
sending. The contract tests additionally validate built payloads against the schema file itself.

Everything copied out of a log line (excerpt, user, user agent) is T3 and is bounded and stripped
of control characters here; Layer 2 spotlights it again before any model sees it.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from harness.contracts import SiemAlertPayload
from harness.escalation.models import (
    AlertActor,
    AlertEvidenceContext,
    AlertRule,
    AlertTarget,
)
from harness.siem.events import iso
from harness.siem.rules import AlertChange
from harness.util import strip_control_chars

SCHEMA_VERSION = "1.0"
MAX_EXCERPT_LINES = 20
MAX_EXCERPT_CHARS = 2048

_ALIAS = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_LOG_FILE = re.compile(r"^[A-Za-z0-9._/-]{1,128}$")


#: One definition of the wire contract: the canonical model in ``harness.contracts``.
SiemAlertV1 = SiemAlertPayload


def to_payload(model: SiemAlertPayload) -> dict[str, Any]:
    return model.model_dump(mode="json", exclude_none=True)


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

    model = SiemAlertPayload(
        alert_id=alert.alert_id,
        detected_at=detected_at or datetime.now(UTC),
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
        evidence_context=AlertEvidenceContext(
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
    return to_payload(model)


def safe_alias(value: str) -> str:
    """Coerce a host name into the contract's alias grammar (never empty)."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "-", value or "")[:64].strip("-")
    return cleaned or "unknown-host"


def _clean(value: Any, limit: int) -> str:
    text = strip_control_chars(str(value)).replace("\n", " ").strip()
    return text[:limit]
