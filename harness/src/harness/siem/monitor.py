"""The long-running Layer 1 process (design 10, section 4)::

    collector threads ... one per source: poll -> bounded queue
    pipeline thread ..... drain queue -> decode -> detect -> SQLite (one transaction per batch)
    sender thread ....... drain the alert outbox -> POST /api/v1/alerts/ingest (Bearer + HMAC)
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import timedelta
from pathlib import Path
from typing import Any, Callable

from harness.siem.collectors import (
    BoundedQueue,
    Collector,
    DockerLogCollector,
    DockerPsSnapshotter,
    FileTailer,
    ListenPortSnapshotter,
    _Snapshotter,
)
from harness.siem.config import SiemConfig, SourceConfig
from harness.siem.events import RawRecord
from harness.siem.ingest import IngestClient, IngestRouter, IngestSender
from harness.siem.pipeline import Pipeline
from harness.siem.rules import load_rules
from harness.siem.store import EventStore

log = logging.getLogger("harness.siem")

PRUNE_EVERY_S = 3600.0


def build_collector(source: SourceConfig, config: SiemConfig, store: EventStore) -> Collector:
    cursor = store.cursor(source.id)
    if source.type == "file":
        assert source.path is not None
        return FileTailer(source.id, config.resolve(source.path), source.host_alias,
                          fmt=source.format, log_alias=source.log_alias,
                          log_file=source.log_file, cursor=cursor, start_at=source.start_at)
    if source.type == "docker_logs":
        assert source.container is not None
        return DockerLogCollector(source.id, source.container, source.host_alias,
                                  fmt=source.format, log_alias=source.log_alias,
                                  log_file=source.log_file, cursor=cursor,
                                  initial_tail=source.initial_tail)
    if source.type == "docker_ps":
        return DockerPsSnapshotter(source.id, source.host_alias, previous=_previous(cursor))
    root = Path(source.proc_root) if source.proc_root else Path("/proc")
    return ListenPortSnapshotter(source.id, source.host_alias, previous=_previous(cursor),
                                 proc_root=root)


def _previous(cursor: dict[str, object] | None) -> dict[str, dict[str, object]] | None:
    """The persisted inventory of a snapshotter, so a restart diffs against it."""
    value = cursor.get("previous") if cursor else None
    if not isinstance(value, dict):
        return None
    return {str(k): dict(v) for k, v in value.items() if isinstance(v, dict)}


class Monitor:
    def __init__(self, config: SiemConfig, *, client: IngestClient | IngestRouter | None = None,
                 on_batch: Callable[[object], None] | None = None) -> None:
        self.config = config
        self.store = EventStore(config.db)
        rules = load_rules(config.resolve(config.rules_file) if config.rules_file else None)
        self.pipeline = Pipeline(self.store, rules=rules, siem_source=config.siem_source,
                                 sensor=config.sensor, target_ips=config.target_ips)
        self.queue = BoundedQueue(config.queue_size)
        self.collectors = [(s, build_collector(s, config, self.store)) for s in config.sources]
        self.source_hosts = {s.id: s.host_alias for s in config.sources}
        if client is None and config.ingest is not None:
            try:
                client = IngestRouter.from_config(config.ingest)
            except Exception:
                self.store.close()
                raise
        self.sender = IngestSender(self.store, client) if client is not None else None
        if self.sender is not None:
            unrouted = sorted({s.host_alias for s in config.sources
                               if self.sender.router.client_for(s.host_alias) is None})
            if unrouted:
                log.warning("no ingest credentials for %s: their alerts are stored and held "
                            "until those servers are added under ingest.servers",
                            ", ".join(unrouted))
        self.stop_event = threading.Event()
        self._threads: list[threading.Thread] = []
        self._on_batch = on_batch

    # ---------------------------------------------------------------- threads
    def start(self) -> None:
        for source, collector in self.collectors:
            self._spawn(f"collect:{source.id}", self._collect_loop, source, collector)
        self._spawn("pipeline", self._pipeline_loop)
        if self.sender is not None:
            self._spawn("ingest", self._send_loop)

    def stop(self, timeout_s: float = 30.0) -> None:
        """Stop in dependency order and close the store only once nothing can still use it.

        Collectors go first (a ``docker logs`` call can run for its own 15 s timeout), then the
        pipeline thread drains the queue and commits, then the HTTP sender finishes its request.
        Closing the store or the HTTP client under a live thread is what used to raise.
        """
        self.stop_event.set()
        deadline = time.monotonic() + timeout_s
        stragglers: list[str] = []
        for prefix in ("siem-collect:", "siem-pipeline", "siem-ingest"):
            for thread in self._threads:
                if thread.name.startswith(prefix):
                    thread.join(timeout=max(0.0, deadline - time.monotonic()))
                    if thread.is_alive():
                        stragglers.append(thread.name)
        if stragglers:
            log.warning("threads still running after %.0fs, leaving the store open: %s",
                        timeout_s, ", ".join(stragglers))
            return
        if self.sender is not None:
            self.sender.close()
        self.store.close()

    def run_forever(self) -> None:
        self.start()
        try:
            while not self.stop_event.is_set():
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    def _spawn(self, name: str, target: Callable[..., None], *args: object) -> None:
        thread = threading.Thread(target=target, args=args, name=f"siem-{name}", daemon=True)
        thread.start()
        self._threads.append(thread)

    def _collect_loop(self, source: SourceConfig, collector: Collector) -> None:
        while not self.stop_event.is_set():
            try:
                self._poll_once(source, collector)
            except Exception:  # noqa: BLE001 - a broken source must not stop the others
                log.exception("collector %s failed", source.id)
            self.stop_event.wait(source.poll_seconds)

    def _poll_once(self, source: SourceConfig, collector: Collector) -> None:
        before = collector.position()
        records = collector.poll()
        for index, record in enumerate(records):
            if not self.queue.try_put(record):
                # Full: rewind to just after the last record that was queued, so the next poll
                # reads this one and the rest again instead of skipping them.
                queued = self._rewind_cursor(collector, before, records, index)
                collector.rewind(queued)
                log.warning("%s: queue full, will re-read from the saved cursor", source.id)
                break
        notes = getattr(collector, "notes", None)
        while notes:
            log.warning("%s: %s", source.id, notes.pop(0))

    @staticmethod
    def _rewind_cursor(collector: Collector, before: Any,
                       records: list[RawRecord], index: int) -> Any:
        if isinstance(collector, _Snapshotter):
            if index == 0:
                return before
            prev_cursor = records[index - 1].cursor
            if isinstance(prev_cursor, dict) and "previous" in prev_cursor:
                return prev_cursor["previous"]
            return before
        if (
            isinstance(collector, DockerLogCollector)
            and index == 0
            and (before is None or "ts_ns" not in before)
        ):
            first_cursor = records[0].cursor
            if isinstance(first_cursor, dict) and "ts" in first_cursor and "ts_ns" in first_cursor:
                return {"ts": first_cursor["ts"], "ts_ns": first_cursor["ts_ns"], "seen": 0}
        return records[index - 1].cursor if index else before

    def _pipeline_loop(self) -> None:
        last_prune = 0.0
        while not self.stop_event.is_set() or self.queue.qsize():
            batch = self.queue.get_batch(self.config.batch_size, timeout_s=0.2)
            overflow = self.queue.take_overflow()
            if not batch and not overflow:
                continue
            try:
                result = self.pipeline.process(batch, overflow=overflow,
                                               source_hosts=self.source_hosts)
                if result.alerts_new:
                    log.info("alerts raised: %s", ", ".join(result.alerts_new))
                if self._on_batch is not None:
                    self._on_batch(result)
            except Exception:  # noqa: BLE001
                log.exception("pipeline batch failed (%d records)", len(batch))
            if time.monotonic() - last_prune > PRUNE_EVERY_S:
                last_prune = time.monotonic()
                removed = self.store.prune(max_age=timedelta(days=self.config.retention_days),
                                           max_events=self.config.retention_max_events)
                if removed:
                    log.info("retention removed %d events", removed)

    def _send_loop(self) -> None:
        assert self.sender is not None
        interval = self.config.ingest.flush_seconds if self.config.ingest else 2.0
        while not self.stop_event.is_set():
            try:
                for result in self.sender.flush():
                    level = logging.INFO if result.delivered else logging.WARNING
                    log.log(level, "ingest %s -> %s %s", result.alert_id, result.status,
                            result.error or "")
            except Exception:  # noqa: BLE001
                log.exception("ingest flush failed")
            self.stop_event.wait(interval)
