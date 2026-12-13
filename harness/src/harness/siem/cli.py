"""``harness siem ...``: run the Layer 1 collector, replay logs, query the store, flush alerts."""

from __future__ import annotations

import json
import logging
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Optional

import typer
from rich.console import Console
from rich.table import Table

from harness.siem.config import SiemConfig, load_config
from harness.siem.ingest import IngestClient, IngestRouter, IngestSender
from harness.siem.pipeline import SUPPRESSIONS_STATE_KEY, Pipeline, replay_file
from harness.siem.rules import load_rules
from harness.siem.store import QUERY_MAX_LIMIT, EventStore

siem_app = typer.Typer(help="Layer 1 real-time SIEM collector and event store.",
                       no_args_is_help=True)
console = Console(highlight=False)

ConfigOpt = Annotated[Optional[Path], typer.Option("--config", "-c", help="SIEM config (YAML/JSON)")]
DbOpt = Annotated[Optional[Path], typer.Option("--db", help="SQLite store (overrides config)")]


def _config(path: Path | None) -> SiemConfig:
    return load_config(path) if path else SiemConfig()


def _db(config: SiemConfig, db: Path | None) -> Path:
    return db if db is not None else config.db


def _client(config: SiemConfig, url: str | None) -> IngestRouter:
    ingest = config.ingest
    if url is None and ingest is None:
        raise typer.BadParameter("no ingest url: pass --url or set ingest.url in the config")
    from harness.siem.config import IngestConfig

    settings = ingest or IngestConfig(url=url or "")
    try:
        # Looked up through this module so tests can swap the transport.
        return IngestRouter.from_config(settings, url=url, factory=IngestClient)
    except (RuntimeError, ValueError) as exc:
        # Missing credentials or a non-HTTPS endpoint are operator errors, not crashes.
        raise typer.BadParameter(str(exc)) from exc


@siem_app.command("run")
def run_cmd(
    config: Annotated[Path, typer.Option("--config", "-c", help="SIEM config (YAML/JSON)")],
    verbose: Annotated[bool, typer.Option("--verbose", "-v")] = False,
) -> None:
    """Run collectors, inline rules, the store and the ingest sender until Ctrl-C."""
    from harness.siem.monitor import Monitor

    logging.basicConfig(level=logging.DEBUG if verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = load_config(config)
    monitor = Monitor(cfg)
    console.print(f"[bold]aegis-siem[/bold] {len(cfg.sources)} source(s) -> {cfg.db}"
                  + (f", ingest -> {cfg.ingest.url}" if cfg.ingest else ", ingest disabled"))
    monitor.run_forever()


@siem_app.command("replay")
def replay_cmd(
    files: Annotated[list[Path], typer.Argument(help="Log files to replay", exists=True)],
    host: Annotated[str, typer.Option("--host", help="Signed scope alias of the host")],
    fmt: Annotated[str, typer.Option("--format", help="auto|auth|access|docker|raw")] = "auto",
    log_alias: Annotated[Optional[str], typer.Option("--log-alias")] = None,
    config: ConfigOpt = None,
    db: DbOpt = None,
    send: Annotated[bool, typer.Option("--send", help="Flush new alerts to ingest")] = False,
    url: Annotated[Optional[str], typer.Option("--url", help="Ingest URL override")] = None,
) -> None:
    """Feed recorded logs through decode -> rules -> store (idempotent on re-run)."""
    cfg = _config(config)
    rules = load_rules(cfg.resolve(cfg.rules_file) if cfg.rules_file else None)
    with EventStore(_db(cfg, db)) as store:
        pipeline = Pipeline(store, rules=rules, siem_source=cfg.siem_source, sensor=cfg.sensor,
                            target_ips=cfg.target_ips)
        for path in files:
            result = replay_file(pipeline, path, host=host, fmt=fmt, log_alias=log_alias)
            console.print(f"{path.name}: {result.stored} stored, {result.duplicates} already "
                          f"present, {len(result.alerts_new)} new alert(s), "
                          f"{result.alerts_updated} folded")
            for alert_id in result.alerts_new:
                alert = store.get_alert(alert_id)
                if alert:
                    console.print(f"  [{alert.severity}] {alert.rule_id} {alert.entity} "
                                  f"x{alert.event_count} -> {alert.alert_id}")
        if send:
            _flush(store, _client(cfg, url))


@siem_app.command("flush")
def flush_cmd(
    config: ConfigOpt = None,
    db: DbOpt = None,
    url: Annotated[Optional[str], typer.Option("--url", help="Ingest URL override")] = None,
    retry_refused: Annotated[bool, typer.Option("--retry-refused")] = False,
) -> None:
    """Send pending alerts to POST /api/v1/alerts/ingest."""
    cfg = _config(config)
    with EventStore(_db(cfg, db)) as store:
        if retry_refused:
            console.print(f"{store.retry_refused()} refused alert(s) re-queued")
        _flush(store, _client(cfg, url))


def _flush(store: EventStore, router: IngestRouter) -> None:
    sender = IngestSender(store, router)
    try:
        results = sender.flush(limit=500)
        held = sender.held()
    finally:
        sender.close()
    for result in results:
        mark = "ok" if result.delivered else ("refused" if result.permanent else "retry")
        console.print(f"{mark:7} {result.alert_id} {result.status or '-'} {result.error or ''}")
    for host, count in sorted(held.items()):
        console.print(f"held    {count} alert(s) for {host}: no ingest credentials for that server")
    if not results and not held:
        console.print("nothing to send")


@siem_app.command("alerts")
def alerts_cmd(
    config: ConfigOpt = None,
    db: DbOpt = None,
    status: Annotated[Optional[str], typer.Option("--status")] = None,
    limit: Annotated[int, typer.Option("--limit")] = 50,
    as_json: Annotated[bool, typer.Option("--json", help="Print siem_alert_v1 payloads")] = False,
) -> None:
    """List alerts in the local store."""
    cfg = _config(config)
    with EventStore(_db(cfg, db)) as store:
        rows = store.alerts(status=status, limit=limit)
    if as_json:
        typer.echo(json.dumps([r.payload for r in rows], indent=2, ensure_ascii=False))
        return
    table = Table("alert_id", "rule", "sev", "host", "entity", "count", "status", "sent")
    for r in rows:
        table.add_row(r.alert_id, r.rule_id, r.severity, r.host, r.entity, str(r.event_count),
                      r.status, "yes" if r.sent_at else (str(r.last_status or "pending")))
    console.print(table)


@siem_app.command("query")
def query_cmd(
    config: ConfigOpt = None,
    db: DbOpt = None,
    since: Annotated[str, typer.Option("--since", help="e.g. 15m, 2h, 1d")] = "1h",
    start: Annotated[Optional[str], typer.Option("--start", help="ISO-8601 start")] = None,
    end: Annotated[Optional[str], typer.Option("--end", help="ISO-8601 end")] = None,
    host: Annotated[Optional[str], typer.Option("--host")] = None,
    text: Annotated[Optional[str], typer.Option("--text", help="Full-text search")] = None,
    action: Annotated[Optional[str], typer.Option("--action")] = None,
    src_ip: Annotated[Optional[str], typer.Option("--src-ip")] = None,
    limit: Annotated[int, typer.Option("--limit", max=QUERY_MAX_LIMIT)] = 50,
) -> None:
    """Bounded read of stored events (the same API ``log.query`` uses)."""
    cfg = _config(config)
    end_dt = _parse_time(end) if end else datetime.now(UTC)
    start_dt = _parse_time(start) if start else end_dt - _parse_since(since)
    with EventStore(_db(cfg, db), read_only=True) as store:
        try:
            rows = store.query(start=start_dt, end=end_dt, limit=limit, host=host, text=text,
                               action=action, src_ip=src_ip)
        except ValueError as exc:  # range or limit outside the log.query bounds
            raise typer.BadParameter(str(exc)) from exc
    for row in rows:
        typer.echo(json.dumps(row, ensure_ascii=False))


@siem_app.command("suppress")
def suppress_cmd(
    rule_id: Annotated[str, typer.Argument(help="Rule id, or * for all rules")],
    entity: Annotated[str, typer.Option("--entity", help="e.g. source.ip=10.77.0.10")] = "*",
    host: Annotated[str, typer.Option("--host")] = "*",
    hours: Annotated[Optional[float], typer.Option("--hours", help="Expiry; omit = permanent")] = None,
    reason: Annotated[str, typer.Option("--reason")] = "",
    config: ConfigOpt = None,
    db: DbOpt = None,
) -> None:
    """Record an auditable suppression (applies on the collector's next start)."""
    cfg = _config(config)
    with EventStore(_db(cfg, db)) as store:
        items = list(store.get_state(SUPPRESSIONS_STATE_KEY, []))
        until = (datetime.now(UTC) + timedelta(hours=hours)).timestamp() if hours else None
        items.append({"rule_id": rule_id, "entity": entity, "host": host, "until": until,
                      "reason": reason, "created_at": datetime.now(UTC).isoformat()})
        store.set_state(SUPPRESSIONS_STATE_KEY, items)
    console.print(f"suppressed {rule_id} host={host} entity={entity}")


def _parse_since(value: str) -> timedelta:
    match = re.fullmatch(r"(\d+)([smhd])", value.strip())
    if not match:
        raise typer.BadParameter("use e.g. 30m, 2h, 1d")
    n, unit = int(match.group(1)), match.group(2)
    return timedelta(**{{"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}[unit]: n})


def _parse_time(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
