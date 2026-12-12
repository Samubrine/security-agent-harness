"""Layer 1: real-time SIEM collector, inline detection and local event store (issue #8).

Zero LLM in this layer. Planned modules (see docs/design/10-local-realtime-monitor.md):

* collectors  - log tailers with saved cursors, container/process/port snapshotters, bounded queue
* normalize   - line decoding into ECS-subset events with raw-record hashes and trust labels
* rules       - single-event rules, sliding-window bursts, baseline drift, dedup/suppression
* store       - SQLite WAL + FTS5 (`events`, `events_fts`, `alerts`, `state`)
* ingest      - HMAC-signed `siem_alert_v1` sender to `POST /api/v1/alerts/ingest`

Layer 2 reads the store through the `log.query` provider in `harness.providers.native`.
"""
