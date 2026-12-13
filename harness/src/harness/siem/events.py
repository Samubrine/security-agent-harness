"""The two record shapes Layer 1 moves around: a raw collected line and a normalised event.

``RawRecord`` is what a collector hands the bounded queue: bytes it read plus the cursor that
says where it read them, so the pipeline can commit the cursor in the same SQLite transaction as
the events it produced (a restart then neither loses nor duplicates a line).

``SiemEvent`` is one decoded record in an ECS field subset (design 10, section 3.3). Rules and
``log.query`` address fields by their ECS dotted name (``source.ip``, ``event.action``), so a
Sigma-style selection is written once and applies to every source.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

#: Fields whose values an attacker can author (usernames, URLs, user agents, free text). They are
#: T3 wherever they travel: Layer 2 spotlights them before they reach a prompt (design 10, 6.3).
T3_FIELDS: frozenset[str] = frozenset(
    {
        "user.name",
        "url.original",
        "user_agent.original",
        "http.request.referrer",
        "process.command_line",
        "message",
        "event.original",
    }
)

#: Upper bound on the stored raw line. A longer line is still hashed in full, so the evidence
#: hash stays verifiable against the source even when the stored copy is cut.
RAW_LIMIT = 8192


@dataclass(frozen=True, slots=True)
class RawRecord:
    """One line (or one snapshot diff) as a collector produced it."""

    source_id: str
    line: str
    #: Format hint for the decoder: auth | access | docker | auto | raw | event.
    fmt: str
    host: str
    #: Cursor to persist once this record is committed (None for snapshot-style sources whose
    #: state is kept by the collector itself).
    cursor: dict[str, Any] | None = None
    #: Stable identity of the record inside its source (e.g. ``"<file-id>:<offset>"``). Used to
    #: derive a deterministic event id, so a replayed line is ignored by the store, not doubled.
    origin: str | None = None
    log_file: str | None = None
    log_alias: str | None = None
    received_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    #: Pre-normalised fields for collector-made events (snapshot diffs, overflow notices).
    preset: dict[str, Any] | None = None


@dataclass(slots=True)
class SiemEvent:
    """A normalised event. ``fields`` carries ECS dotted keys beyond the fixed columns."""

    timestamp: datetime
    host: str
    source_id: str
    dataset: str
    category: str
    action: str
    outcome: str = "unknown"
    kind: str = "event"
    message: str = ""
    raw: str = ""
    raw_sha256: str = ""
    fields: dict[str, Any] = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)
    event_id: str = ""
    trust: str = "T2"
    log_file: str | None = None
    log_alias: str | None = None
    ingested_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    # ------------------------------------------------------------------ field access
    def get(self, key: str) -> Any:
        """Read a field by its ECS dotted name. Unknown names read as ``None``."""
        fixed = {
            "@timestamp": self.timestamp,
            "host.name": self.host,
            "event.dataset": self.dataset,
            "event.category": self.category,
            "event.action": self.action,
            "event.outcome": self.outcome,
            "event.kind": self.kind,
            "event.id": self.event_id,
            "message": self.message,
            "tags": self.tags,
            "log.file.path": self.log_file,
            "aegis.source": self.source_id,
        }
        if key in fixed:
            return fixed[key]
        return self.fields.get(key)

    @property
    def epoch(self) -> float:
        return self.timestamp.timestamp()

    def to_doc(self) -> dict[str, Any]:
        """The JSON body stored in ``events.body`` and returned by ``log.query``."""
        doc: dict[str, Any] = {
            "@timestamp": _iso(self.timestamp),
            "event.id": self.event_id,
            "event.kind": self.kind,
            "event.dataset": self.dataset,
            "event.category": self.category,
            "event.action": self.action,
            "event.outcome": self.outcome,
            "event.ingested": _iso(self.ingested_at),
            "host.name": self.host,
            "message": self.message,
            "tags": list(self.tags),
            "aegis.source": self.source_id,
            "aegis.trust": self.trust,
            "aegis.raw_sha256": self.raw_sha256,
        }
        if self.log_file:
            doc["log.file.path"] = self.log_file
        if self.log_alias:
            doc["aegis.log_alias"] = self.log_alias
        doc.update(self.fields)
        present = sorted(k for k in T3_FIELDS if doc.get(k))
        if self.raw:
            doc["event.original"] = self.raw
            present = sorted({*present, "event.original"})
        doc["aegis.t3_fields"] = present
        return doc


def raw_hash(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8", errors="surrogateescape")).hexdigest()


def derive_event_id(source_id: str, origin: str | None, digest: str) -> str:
    """Deterministic when the collector knows where the line came from, random otherwise."""
    if origin is None:
        import secrets

        return "ev-" + secrets.token_hex(10)
    material = f"{source_id}\x00{origin}\x00{digest}".encode()
    return "ev-" + hashlib.sha256(material).hexdigest()[:20]


def _iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def iso(dt: datetime) -> str:
    return _iso(dt)
