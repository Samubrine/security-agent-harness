"""Stage 4: inline detection, zero LLM (design 10, section 3.4).

Four rule shapes, all declarative (``rules.yaml``) and evaluated per event in microseconds:

* ``single``    one event matches a Sigma-subset selection;
* ``window``    at least ``threshold`` matching events for one entity inside ``window_seconds``
                (sliding counter keyed by rule + host + ``group_by`` fields);
* ``sequence``  a ``window`` that only fires when a ``followed_by`` event arrives for the same
                entity (e.g. a failed-password burst followed by a successful login);
* ``baseline``  a ``key`` value never seen during the learning period (new listening port, new
                container) fires once it appears afterwards.

**Dedup and suppression.** A detection whose (rule, host, entity) already has an open alert seen
within ``dedup_seconds`` folds into it (count + last-seen) instead of raising a new one. Operator
suppressions are stored in ``state`` and skip matching detections, counted, never silently.

Time is **event time**, not wall-clock time, so replaying a recorded stream at any speed gives the
same alerts with the same deterministic ids. Severity comes from the rule, never from a model (D6).

Selection syntax (a deliberately small Sigma subset, open question O-R3): ``field: value`` or
``field: [v1, v2]`` (OR); modifiers ``|contains``, ``|startswith``, ``|endswith``, ``|re``,
``|gt``, ``|gte``, ``|lt``, ``|lte`` and ``|all`` (list must all match). A list-valued event field
such as ``tags`` matches when any element matches. ``filter`` is the Sigma ``and not`` clause.
"""

from __future__ import annotations

import hashlib
import re
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterable

import yaml

from harness.siem.events import SiemEvent

RULE_TYPES = frozenset({"single", "window", "sequence", "baseline"})
SEVERITIES = ("info", "low", "medium", "high", "critical")
CATEGORIES = frozenset(
    {"authentication", "web_attack", "port_scan", "service_anomaly", "vulnerability",
     "policy_drift", "other"}
)
#: Excerpt lines kept per open window/alert. ``siem_alert_v1`` allows at most 20.
MAX_HITS = 64
MAX_ALERT_EVENT_IDS = 200
#: Event-time seconds between sweeps that evict expired windows and open alerts.
GC_INTERVAL_S = 60.0

DEFAULT_RULES_FILE = Path(__file__).with_name("rules.yaml")


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    name: str
    severity: str
    type: str
    selection: dict[str, Any]
    category: str = "other"
    filter: dict[str, Any] | None = None
    group_by: tuple[str, ...] = ()
    threshold: int = 1
    window_seconds: int = 60
    followed_by: dict[str, Any] | None = None
    key: tuple[str, ...] = ()
    learn: dict[str, Any] | None = None
    learning_seconds: int = 600
    dedup_seconds: int = 900
    service: str | None = None
    port: int | None = None
    version: str = "1.0"
    description: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Rule:
        rule_type = str(data.get("type", "single"))
        severity = str(data["severity"])
        category = str(data.get("category", "other"))
        if rule_type not in RULE_TYPES:
            raise ValueError(f"rule {data.get('id')}: unknown type {rule_type!r}")
        if severity not in SEVERITIES:
            raise ValueError(f"rule {data.get('id')}: unknown severity {severity!r}")
        if category not in CATEGORIES:
            raise ValueError(f"rule {data.get('id')}: unknown category {category!r}")
        rule = cls(
            id=str(data["id"]),
            name=str(data["name"]),
            severity=severity,
            type=rule_type,
            selection=dict(data.get("selection") or {}),
            category=category,
            filter=dict(data["filter"]) if data.get("filter") else None,
            group_by=tuple(data.get("group_by") or ()),
            threshold=int(data.get("threshold", 1)),
            window_seconds=int(data.get("window_seconds", 60)),
            followed_by=dict(data["followed_by"]) if data.get("followed_by") else None,
            key=tuple(data.get("key") or ()),
            learn=dict(data["learn"]) if data.get("learn") else None,
            learning_seconds=int(data.get("learning_seconds", 600)),
            dedup_seconds=int(data.get("dedup_seconds", 900)),
            service=data.get("service"),
            port=int(data["port"]) if data.get("port") else None,
            version=str(data.get("version", "1.0")),
            description=str(data.get("description", "")),
        )
        if not rule.selection:
            raise ValueError(f"rule {rule.id}: empty selection")
        if rule.type == "sequence" and not rule.followed_by:
            raise ValueError(f"rule {rule.id}: sequence rule needs followed_by")
        if rule.type == "baseline" and not rule.key:
            raise ValueError(f"rule {rule.id}: baseline rule needs key")
        if not 1 <= rule.threshold <= MAX_HITS:
            raise ValueError(f"rule {rule.id}: threshold must be 1..{MAX_HITS}")
        return rule


def load_rules(path: Path | None = None) -> list[Rule]:
    data = yaml.safe_load((path or DEFAULT_RULES_FILE).read_text(encoding="utf-8")) or {}
    rules = [Rule.from_dict(item) for item in data.get("rules", [])]
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate rule ids")
    return rules


# --------------------------------------------------------------------------- selection matching
def matches(selection: dict[str, Any] | None, event: SiemEvent) -> bool:
    if not selection:
        return False
    for spec, expected in selection.items():
        name, *mods = spec.split("|")
        if not _field_matches(event.get(name), expected, mods):
            return False
    return True


def _field_matches(actual: Any, expected: Any, mods: list[str]) -> bool:
    if actual is None:
        return expected is None
    values = actual if isinstance(actual, (list, tuple, set)) else [actual]
    wanted = expected if isinstance(expected, list) else [expected]
    require_all = "all" in mods
    op = next((m for m in mods if m != "all"), "eq")
    results = [any(_compare(v, w, op) for v in values) for w in wanted]
    return all(results) if require_all else any(results)


def _compare(actual: Any, wanted: Any, op: str) -> bool:
    if op in {"gt", "gte", "lt", "lte"}:
        try:
            a, w = float(actual), float(wanted)
        except (TypeError, ValueError):
            return False
        return {"gt": a > w, "gte": a >= w, "lt": a < w, "lte": a <= w}[op]
    if isinstance(wanted, bool) or isinstance(actual, bool):
        return actual == wanted
    a, w = str(actual), str(wanted)
    if op == "eq":
        if isinstance(wanted, (int, float)):
            return a == w
        return a.lower() == w.lower()
    if op == "contains":
        return w.lower() in a.lower()
    if op == "startswith":
        return a.lower().startswith(w.lower())
    if op == "endswith":
        return a.lower().endswith(w.lower())
    if op == "re":
        return re.search(w, a) is not None
    raise ValueError(f"unknown selection modifier {op!r}")


# --------------------------------------------------------------------------- engine
@dataclass(slots=True)
class Hit:
    """The part of an event a window keeps: enough to cite it and quote it, no more."""

    epoch: float
    event_id: str
    raw: str
    fields: dict[str, Any]

    @classmethod
    def of(cls, event: SiemEvent) -> Hit:
        keep = {k: event.fields[k] for k in ("source.ip", "user.name", "user_agent.original",
                                             "destination.port", "container.name")
                if k in event.fields}
        return cls(event.epoch, event.event_id, event.raw or event.message, keep)


@dataclass(slots=True)
class OpenAlert:
    alert_id: str
    rule_id: str
    host: str
    entity: str
    first_seen: float
    last_seen: float
    count: int
    event_ids: list[str]


@dataclass(slots=True)
class AlertChange:
    """What the engine hands the pipeline: a new alert to emit, or a fold into an open one."""

    kind: str  # "new" | "update"
    rule: Rule
    alert: OpenAlert
    hits: list[Hit] = field(default_factory=list)
    entity_fields: dict[str, Any] = field(default_factory=dict)
    trigger: SiemEvent | None = None


@dataclass(slots=True)
class Suppression:
    rule_id: str
    host: str = "*"
    entity: str = "*"
    until: float | None = None
    reason: str = ""

    def applies(self, rule_id: str, host: str, entity: str, now: float) -> bool:
        if self.until is not None and now > self.until:
            return False
        return (self.rule_id in {rule_id, "*"} and self.host in {host, "*"}
                and self.entity in {entity, "*"})


class DetectionEngine:
    """Holds sliding windows, baselines and open-alert dedup state; checkpointable to ``state``."""

    def __init__(self, rules: Iterable[Rule], *, suppressions: Iterable[Suppression] = ()) -> None:
        self.rules = list(rules)
        self.suppressions = list(suppressions)
        self._windows: dict[tuple[str, str, str], deque[Hit]] = {}
        self._open: dict[tuple[str, str, str], OpenAlert] = {}
        self._window_source: dict[tuple[str, str, str], str] = {}
        self._open_source: dict[tuple[str, str, str], str] = {}
        #: Baselines are per (rule, host): one host's ports must not teach another host's.
        self._baseline: dict[tuple[str, str], set[str]] = {}
        self._learn_start: dict[tuple[str, str], float] = {}
        self._rules_by_id = {r.id: r for r in self.rules}
        self._stream_watermarks: dict[tuple[str, str], float] = {}
        self._stream_last_gc: dict[tuple[str, str], float] = {}
        self._last_gc = 0.0
        self.watermark = 0.0
        self.suppressed = 0

    # ---------------------------------------------------------------- evaluation
    def evaluate(self, event: SiemEvent) -> list[AlertChange]:
        self.watermark = max(self.watermark, event.epoch)
        stream_key = (event.source_id, event.host)
        stream_wm = max(self._stream_watermarks.get(stream_key, 0.0), event.epoch)
        self._stream_watermarks[stream_key] = stream_wm
        if (
            self.watermark - self._last_gc >= GC_INTERVAL_S
            or stream_wm - self._stream_last_gc.get(stream_key, 0.0) >= GC_INTERVAL_S
        ):
            self._evict_expired()
        changes: list[AlertChange] = []
        for rule in self.rules:
            if rule.filter and matches(rule.filter, event):
                continue
            change = getattr(self, f"_eval_{rule.type}")(rule, event)
            if change is not None:
                changes.append(change)
        return changes

    def _eval_single(self, rule: Rule, event: SiemEvent) -> AlertChange | None:
        if not matches(rule.selection, event):
            return None
        entity, fields = _entity(rule.group_by, event)
        return self._raise(rule, event, entity, fields, [Hit.of(event)])

    def _eval_window(self, rule: Rule, event: SiemEvent) -> AlertChange | None:
        if not matches(rule.selection, event):
            return None
        entity, fields = _entity(rule.group_by, event)
        hits = self._slide(rule, event.host, entity, event.epoch, source_id=event.source_id)
        hits.append(Hit.of(event))
        key = (rule.id, event.host, entity)
        if self._is_open(rule, key, event.epoch) or len(hits) >= rule.threshold:
            return self._raise(rule, event, entity, fields, list(hits))
        return None

    def _eval_sequence(self, rule: Rule, event: SiemEvent) -> AlertChange | None:
        if matches(rule.selection, event):
            entity, _ = _entity(rule.group_by, event)
            self._slide(rule, event.host, entity, event.epoch, source_id=event.source_id).append(
                Hit.of(event)
            )
            return None
        if not matches(rule.followed_by, event):
            return None
        entity, fields = _entity(rule.group_by, event)
        hits = self._slide(rule, event.host, entity, event.epoch)
        if len(hits) < rule.threshold:
            return None
        return self._raise(rule, event, entity, fields, [*hits, Hit.of(event)])

    def _eval_baseline(self, rule: Rule, event: SiemEvent) -> AlertChange | None:
        is_selected = matches(rule.selection, event)
        is_learn = matches(rule.learn, event)
        if not is_selected and not is_learn:
            return None
        entity, fields = _entity(rule.key, event)
        scope = (rule.id, event.host)
        known = self._baseline.setdefault(scope, set())
        start = self._learn_start.setdefault(scope, event.epoch)
        in_learning = event.epoch < start + rule.learning_seconds
        if is_learn or (is_selected and in_learning):
            # Inventory (`learn`) events always teach the baseline; selected (`*_opened` /
            # `*_started`) events only teach it during the initial learning window so post-learning
            # alerts stay unlearned until confirmed by an inventory observation.
            known.add(entity)
            return None
        fire = is_selected and entity not in known
        if not fire:
            return None
        return self._raise(rule, event, entity, fields, [Hit.of(event)])

    # ---------------------------------------------------------------- dedup + suppression
    def _raise(
        self,
        rule: Rule,
        event: SiemEvent,
        entity: str,
        fields: dict[str, Any],
        hits: list[Hit],
    ) -> AlertChange | None:
        now = datetime.now(UTC).timestamp()
        if any(s.applies(rule.id, event.host, entity, now) for s in self.suppressions):
            self.suppressed += 1
            return None
        key = (rule.id, event.host, entity)
        if self._is_open(rule, key, event.epoch):
            open_alert = self._open[key]
            open_alert.last_seen = max(open_alert.last_seen, event.epoch)
            open_alert.count += 1
            if len(open_alert.event_ids) < MAX_ALERT_EVENT_IDS:
                open_alert.event_ids.append(event.event_id)
            self._open_source[key] = event.source_id
            return AlertChange("update", rule, open_alert, [Hit.of(event)], fields, event)
        first = min(h.epoch for h in hits)
        ids: list[str] = []
        for hit in hits:
            if hit.event_id not in ids:
                ids.append(hit.event_id)
        open_alert = OpenAlert(
            alert_id=alert_id_for(rule.id, event.host, entity, first),
            rule_id=rule.id,
            host=event.host,
            entity=entity,
            first_seen=first,
            last_seen=event.epoch,
            count=len(ids),
            event_ids=ids[:MAX_ALERT_EVENT_IDS],
        )
        self._open[key] = open_alert
        self._open_source[key] = event.source_id
        return AlertChange("new", rule, open_alert, hits, fields, event)

    def _is_open(self, rule: Rule, key: tuple[str, str, str], epoch: float) -> bool:
        current = self._open.get(key)
        return current is not None and epoch - current.last_seen <= rule.dedup_seconds

    def _slide(self, rule: Rule, host: str, entity: str, epoch: float, *,
               source_id: str | None = None) -> deque[Hit]:
        key = (rule.id, host, entity)
        hits = self._windows.get(key)
        if hits is None:
            hits = self._windows[key] = deque(maxlen=MAX_HITS)
        if source_id is not None:
            self._window_source[key] = source_id
        while hits and hits[0].epoch < epoch - rule.window_seconds:
            hits.popleft()
        return hits

    def _watermark_for(self, source_id: str | None, host: str) -> float:
        if source_id is not None:
            return self._stream_watermarks.get((source_id, host), self.watermark)
        return self.watermark

    def _evict_expired(self) -> None:
        """Drop windows and open alerts that can no longer influence a decision."""
        self._last_gc = self.watermark
        for sk, wm in self._stream_watermarks.items():
            self._stream_last_gc[sk] = wm
        for key in [
            k for k, hits in self._windows.items()
            if not hits or self._expired(
                k[0], hits[-1].epoch, "window_seconds",
                self._watermark_for(self._window_source.get(k), k[1]),
            )
        ]:
            del self._windows[key]
            self._window_source.pop(key, None)
        for key in [
            k for k, a in self._open.items()
            if self._expired(
                a.rule_id, a.last_seen, "dedup_seconds",
                self._watermark_for(self._open_source.get(k), a.host),
            )
        ]:
            del self._open[key]
            self._open_source.pop(key, None)

    def _expired(self, rule_id: str, last_epoch: float, attr: str, watermark: float) -> bool:
        rule = self._rules_by_id.get(rule_id)
        if rule is None:
            return True
        return watermark - last_epoch > getattr(rule, attr)

    # ---------------------------------------------------------------- checkpoint
    def snapshot(self) -> dict[str, Any]:
        """Bounded engine state for the ``state`` table (stale windows/alerts are dropped)."""
        horizon = {r.id: max(r.window_seconds, r.dedup_seconds) * 2 for r in self.rules}
        windows = [
            [rid, host, entity, [[h.epoch, h.event_id, h.raw, h.fields] for h in hits]]
            for (rid, host, entity), hits in self._windows.items()
            if hits
            and self._watermark_for(self._window_source.get((rid, host, entity)), host)
            - hits[-1].epoch <= horizon.get(rid, 0)
        ]
        open_alerts = [
            [a.alert_id, a.rule_id, a.host, a.entity, a.first_seen, a.last_seen, a.count,
             a.event_ids]
            for k, a in self._open.items()
            if self._watermark_for(self._open_source.get(k), a.host) - a.last_seen
            <= horizon.get(a.rule_id, 0)
        ]
        return {
            "watermark": self.watermark,
            "stream_watermarks": [[src, host, wm]
                                  for (src, host), wm in sorted(self._stream_watermarks.items())],
            "window_sources": [[rid, host, entity, src]
                               for (rid, host, entity), src in sorted(self._window_source.items())
                               if (rid, host, entity) in self._windows],
            "open_sources": [[rid, host, entity, src]
                             for (rid, host, entity), src in sorted(self._open_source.items())
                             if (rid, host, entity) in self._open],
            "windows": windows,
            "open": open_alerts,
            "baseline": [[rid, host, sorted(keys)]
                         for (rid, host), keys in sorted(self._baseline.items())],
            "learn_start": [[rid, host, start]
                            for (rid, host), start in sorted(self._learn_start.items())],
            "suppressed": self.suppressed,
        }

    def restore(self, data: dict[str, Any] | None) -> None:
        if not data:
            return
        self.watermark = float(data.get("watermark", 0.0))
        self.suppressed = int(data.get("suppressed", 0))
        for src, host, wm in data.get("stream_watermarks", []):
            self._stream_watermarks[(str(src), str(host))] = float(wm)
        for rid, host, entity, src in data.get("window_sources", []):
            self._window_source[(str(rid), str(host), str(entity))] = str(src)
        for rid, host, entity, src in data.get("open_sources", []):
            self._open_source[(str(rid), str(host), str(entity))] = str(src)
        for rid, host, entity, hits in data.get("windows", []):
            window: deque[Hit] = deque(maxlen=MAX_HITS)
            window.extend(Hit(float(e), str(i), str(r), dict(f)) for e, i, r, f in hits)
            self._windows[(rid, host, entity)] = window
        for aid, rid, host, entity, first, last, count, ids in data.get("open", []):
            self._open[(rid, host, entity)] = OpenAlert(aid, rid, host, entity, float(first),
                                                       float(last), int(count), list(ids))
        # Older checkpoints keyed baselines by rule only; they cannot be attributed to a host and
        # are relearned (a dict here, a list of [rule, host, ...] rows from this version on).
        baseline, learn_start = data.get("baseline", []), data.get("learn_start", [])
        if isinstance(baseline, list):
            self._baseline = {(str(r), str(h)): set(keys) for r, h, keys in baseline}
        if isinstance(learn_start, list):
            self._learn_start = {(str(r), str(h)): float(v) for r, h, v in learn_start}


def _entity(fields: tuple[str, ...], event: SiemEvent) -> tuple[str, dict[str, Any]]:
    values = {name: event.get(name) for name in fields}
    entity = "|".join(f"{name}={'' if v is None else v}" for name, v in values.items()) or "-"
    return entity, {k: v for k, v in values.items() if v is not None}


def alert_id_for(rule_id: str, host: str, entity: str, first_epoch: float) -> str:
    """Deterministic, so a replayed stream reproduces ids and Laravel's idempotency holds."""
    day = datetime.fromtimestamp(first_epoch, UTC).strftime("%Y%m%d")
    material = f"{rule_id}\x00{host}\x00{entity}\x00{first_epoch:.6f}".encode()
    return f"siem-{day}-{hashlib.sha256(material).hexdigest()[:16]}"


def suppressions_from_state(value: Any) -> list[Suppression]:
    out: list[Suppression] = []
    for item in value or []:
        if isinstance(item, dict) and item.get("rule_id"):
            out.append(Suppression(
                rule_id=str(item["rule_id"]),
                host=str(item.get("host", "*")),
                entity=str(item.get("entity", "*")),
                until=float(item["until"]) if item.get("until") is not None else None,
                reason=str(item.get("reason", "")),
            ))
    return out
