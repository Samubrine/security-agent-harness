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
from typing import Callable

from harness.siem.collectors import (
    BoundedQueue,
    Collector,
    DockerLogCollector,
    DockerPsSnapshotter,
    FileTailer,
    ListenPortSnapshotter,
)
from harness.siem.config import SiemConfig, SourceConfig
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
        return DockerPsSnapshotter(source.id, source.host_alias)
    root = Path(source.proc_root) if source.proc_root else Path("/proc")
    return ListenPortSnapshotter(source.id, source.host_alias, proc_root=root)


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

    def stop(self, timeout_s: float = 10.0) -> None:
        self.stop_event.set()
        for thread in self._threads:
            thread.join(timeout=timeout_s)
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
                for record in collector.poll():
                    self.queue.put(record)
                notes = getattr(collector, "notes", None)
                while notes:
                    log.warning("%s: %s", source.id, notes.pop(0))
            except Exception:  # noqa: BLE001 - a broken source must not stop the others
                log.exception("collector %s failed", source.id)
            self.stop_event.wait(source.poll_seconds)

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
