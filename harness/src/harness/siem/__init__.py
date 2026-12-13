"""Layer 1: real-time SIEM collector, inline detection and local event store (issue #8).

Zero LLM in this layer (D28). See docs/design/10-local-realtime-monitor.md, stages 2-5:

* ``collectors``  log tailers with saved cursors, ``docker logs`` poller, container/port
                  snapshotters, bounded queue whose overflow becomes an evidence gap
* ``normalize``   one line -> one ECS-subset ``SiemEvent`` with raw-record hash and T2/T3 labels
* ``rules``       single-event, sliding-window, sequence and baseline-drift rules + dedup and
                  suppression (rule set in ``rules.yaml``)
* ``store``       SQLite WAL + FTS5 (``events``, ``events_fts``, ``alerts``, ``state``) and the
                  bounded ``EventStore.query`` read that ``log.query`` exposes to Layer 2
* ``alerts``      ``siem_alert_v1`` payload builder, validated against the frozen contract
* ``ingest``      Bearer + HMAC-SHA256 sender to ``POST /api/v1/alerts/ingest``
* ``pipeline``    decode -> detect -> store in one transaction per batch; ``replay_file``
* ``monitor``     the long-running threads (``harness siem run``)
"""

from harness.siem.events import RawRecord, SiemEvent
from harness.siem.pipeline import Pipeline, replay_file
from harness.siem.store import EventStore

__all__ = ["EventStore", "Pipeline", "RawRecord", "SiemEvent", "replay_file"]
