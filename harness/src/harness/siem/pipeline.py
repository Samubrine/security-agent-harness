"""Stages 3-5 glued together: decode -> detect -> store, one atomic commit per batch.

``Pipeline.process`` is deliberately synchronous and deterministic so the live monitor, the
``harness siem replay`` command and the tests all exercise the same code path.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Sequence

from harness.models import EvidenceGap
from harness.siem.alerts import MAX_EXCERPT_LINES, build_payload
from harness.siem.collectors import FileTailer, overflow_record
from harness.siem.events import RawRecord, SiemEvent, iso
from harness.siem.normalize import decode
from harness.siem.rules import (
    AlertChange,
    DetectionEngine,
    Rule,
    load_rules,
    suppressions_from_state,
)
from harness.siem.store import AlertRow, EventStore
from harness.util import new_id

ENGINE_STATE_KEY = "engine"
GAPS_STATE_KEY = "gaps"
SUPPRESSIONS_STATE_KEY = "suppressions"
MAX_GAPS = 100


@dataclass
class BatchResult:
    received: int = 0
    stored: int = 0
    duplicates: int = 0
    alerts_new: list[str] = field(default_factory=list)
    alerts_updated: int = 0
    gaps: list[EvidenceGap] = field(default_factory=list)

    def merge(self, other: BatchResult) -> None:
        self.received += other.received
        self.stored += other.stored
        self.duplicates += other.duplicates
        self.alerts_new += other.alerts_new
        self.alerts_updated += other.alerts_updated
        self.gaps += other.gaps


class Pipeline:
    def __init__(
        self,
        store: EventStore,
        *,
        rules: Sequence[Rule] | None = None,
        siem_source: str = "aegis-siem",
        sensor: str | None = None,
        target_ips: dict[str, str] | None = None,
    ) -> None:
        self.store = store
        self.engine = DetectionEngine(
            rules if rules is not None else load_rules(),
            suppressions=suppressions_from_state(store.get_state(SUPPRESSIONS_STATE_KEY)),
        )
        self.engine.restore(store.get_state(ENGINE_STATE_KEY))
        self.siem_source = siem_source
        self.sensor = sensor or siem_source
        self.target_ips = dict(target_ips or {})

    def process(
        self,
        records: Sequence[RawRecord],
        *,
        overflow: dict[str, int] | None = None,
        source_hosts: dict[str, str] | None = None,
    ) -> BatchResult:
        result = BatchResult(received=len(records))
        state: dict[str, Any] = {}
        extra: list[RawRecord] = []
        if overflow:
            gaps = list(self.store.get_state(GAPS_STATE_KEY, []))
            for source_id, dropped in sorted(overflow.items()):
                total = int(self.store.get_state(f"overflow:{source_id}", 0)) + dropped
                state[f"overflow:{source_id}"] = total
                host = (source_hosts or {}).get(source_id, "aegis-collector")
                extra.append(overflow_record(source_id, host, dropped, total))
                gap = EvidenceGap(
                    id=new_id("g"),
                    run_id="siem-layer1",
                    kind="partial_coverage",
                    scope={"source": source_id, "dropped": dropped, "dropped_total": total,
                           "at": iso(datetime.now(UTC))},
                    impact=f"{dropped} collected record(s) from {source_id} were dropped by the "
                           "bounded queue and are not in the event store",
                    capability="log.collect",
                )
                result.gaps.append(gap)
                gaps.append(gap.model_dump(mode="json"))
            state[GAPS_STATE_KEY] = gaps[-MAX_GAPS:]

        events: list[SiemEvent] = [decode(r) for r in [*records, *extra]]
        known = self.store.existing_event_ids([e.event_id for e in events])
        cursors: dict[str, dict[str, Any]] = {}
        for record in records:
            if record.cursor is not None:
                cursors[record.source_id] = record.cursor

        alerts_new: list[AlertRow] = []
        alerts_update: dict[str, AlertRow] = {}
        fresh: list[SiemEvent] = []
        for event in events:
            if event.event_id in known:
                result.duplicates += 1
                continue
            known.add(event.event_id)
            fresh.append(event)
            for change in self.engine.evaluate(event):
                row = self._row(change)
                if change.kind == "new":
                    alerts_new.append(row)
                    result.alerts_new.append(row.alert_id)
                else:
                    alerts_update[row.alert_id] = _merge_update_row(
                        alerts_update.get(row.alert_id), row
                    )
        result.alerts_updated = len(alerts_update)
        state[ENGINE_STATE_KEY] = self.engine.snapshot()
        result.stored = self.store.commit(
            fresh,
            cursors=cursors,
            alerts_new=alerts_new,
            alerts_update=list(alerts_update.values()),
            state=state,
        )
        return result

    def _row(self, change: AlertChange) -> AlertRow:
        alert = change.alert
        # A folded update carries a payload too: the store merges it into the outbox copy while
        # the alert has not been delivered, so what is sent reflects the final count and window.
        payload = build_payload(
            change,
            siem_source=self.siem_source,
            sensor=self.sensor,
            target_ip=self.target_ips.get(alert.host),
        )
        return AlertRow(
            alert_id=alert.alert_id,
            rule_id=change.rule.id,
            rule_name=change.rule.name,
            category=change.rule.category,
            severity=change.rule.severity,
            host=alert.host,
            entity=alert.entity,
            first_seen=iso(datetime.fromtimestamp(alert.first_seen, UTC)),
            last_seen=iso(datetime.fromtimestamp(alert.last_seen, UTC)),
            event_count=alert.count,
            status="new",
            event_ids=list(alert.event_ids),
            payload=payload,
        )


def _merge_update_row(prev: AlertRow | None, row: AlertRow) -> AlertRow:
    """Keep excerpt lines from every folded update of an alert within one batch."""
    if prev is None:
        return row
    prev_excerpt = list(prev.payload.get("evidence_context", {}).get("raw_excerpt", []))
    new_excerpt = list(row.payload.get("evidence_context", {}).get("raw_excerpt", []))
    payload = dict(row.payload)
    ctx = dict(payload.get("evidence_context", {}))
    ctx["raw_excerpt"] = (prev_excerpt + new_excerpt)[-MAX_EXCERPT_LINES:]
    payload["evidence_context"] = ctx
    return AlertRow(
        alert_id=row.alert_id,
        rule_id=row.rule_id,
        rule_name=row.rule_name,
        category=row.category,
        severity=row.severity,
        host=row.host,
        entity=row.entity,
        first_seen=row.first_seen,
        last_seen=row.last_seen,
        event_count=row.event_count,
        status=row.status,
        event_ids=row.event_ids,
        payload=payload,
        sent_at=row.sent_at,
        send_attempts=row.send_attempts,
        last_status=row.last_status,
        last_error=row.last_error,
    )


def replay_file(
    pipeline: Pipeline,
    path: Path,
    *,
    host: str,
    fmt: str = "auto",
    source_id: str | None = None,
    log_alias: str | None = None,
    log_file: str | None = None,
    batch_size: int = 500,
) -> BatchResult:
    """Feed a recorded log through the pipeline as a tailer would, resuming from its cursor.

    Re-running a replay is a no-op for lines already committed: the cursor and the deterministic
    event ids both see to that.
    """
    sid = source_id or f"replay:{host}:{Path(path).name}"
    tailer = FileTailer(sid, Path(path), host, fmt=fmt, log_alias=log_alias, log_file=log_file,
                        cursor=pipeline.store.cursor(sid), emit_partial=True)
    total = BatchResult()
    while True:
        records = tailer.poll()
        if not records:
            break
        for start in range(0, len(records), batch_size):
            total.merge(pipeline.process(records[start : start + batch_size]))
    return total
