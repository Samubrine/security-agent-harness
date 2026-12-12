"""Layer 1 (issue #8): the operator surface around the pipeline.

``harness siem`` commands, config loading and validation, how the monitor builds its
collectors from config, the ``ss`` fallback for listening ports, and age-based retention.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from harness.cli import app
from harness.siem import cli as siem_cli
from harness.siem.collectors import (
    DockerLogCollector,
    DockerPsSnapshotter,
    FileTailer,
    ListenPortSnapshotter,
)
from harness.siem.config import IngestConfig, SiemConfig, SourceConfig, load_config
from harness.siem.events import RawRecord
from harness.siem.ingest import IngestClient, verify
from harness.siem.monitor import Monitor, build_collector
from harness.siem.pipeline import Pipeline
from harness.siem.store import EventStore

FIXTURES = Path(__file__).parent / "fixtures"
runner = CliRunner()
WIDE = {"COLUMNS": "240", "NO_COLOR": "1"}


def invoke(*args: str, env: dict[str, str] | None = None):
    return runner.invoke(app, ["siem", *args], env={**WIDE, **(env or {})})


def replay(db: Path) -> None:
    result = invoke("replay", str(FIXTURES / "logs" / "auth.log"), "--host", "lab-web-01",
                    "--format", "auth", "--log-alias", "lab-logs", "--db", str(db))
    assert result.exit_code == 0, result.output


# --------------------------------------------------------------------------- CLI
def test_siem_is_registered_on_the_main_cli() -> None:
    result = runner.invoke(app, ["siem", "--help"], env=WIDE)
    assert result.exit_code == 0
    for command in ("run", "replay", "alerts", "query", "flush", "suppress"):
        assert command in result.output


def test_replay_reports_alerts_and_is_idempotent(tmp_path: Path) -> None:
    db = tmp_path / "e.sqlite"
    first = invoke("replay", str(FIXTURES / "logs" / "auth.log"), "--host", "lab-web-01",
                   "--format", "auth", "--db", str(db))
    assert first.exit_code == 0, first.output
    assert "22 stored" in first.output
    assert "SIEM-SSH-001" in first.output and "SIEM-SSH-002" in first.output
    second = invoke("replay", str(FIXTURES / "logs" / "auth.log"), "--host", "lab-web-01",
                    "--format", "auth", "--db", str(db))
    assert second.exit_code == 0
    assert "0 stored" in second.output and "0 new alert(s)" in second.output


def test_replay_rejects_a_missing_file(tmp_path: Path) -> None:
    result = invoke("replay", str(tmp_path / "nope.log"), "--host", "h", "--db",
                    str(tmp_path / "e.sqlite"))
    assert result.exit_code != 0


def test_alerts_table_and_json(tmp_path: Path) -> None:
    db = tmp_path / "e.sqlite"
    replay(db)
    table = invoke("alerts", "--db", str(db))
    assert table.exit_code == 0
    assert "SIEM-SSH-001" in table.output and "pending" in table.output
    as_json = invoke("alerts", "--db", str(db), "--json")
    payloads = json.loads(as_json.output)
    assert {p["rule"]["id"] for p in payloads} == {"SIEM-SSH-001", "SIEM-SSH-002"}
    assert all(p["schema_version"] == "1.0" for p in payloads)


def test_query_filters_and_bounds(tmp_path: Path) -> None:
    db = tmp_path / "e.sqlite"
    replay(db)
    window = ["--start", f"{datetime.now(UTC).year}-09-15T00:00:00Z",
              "--end", f"{datetime.now(UTC).year}-09-16T00:00:00Z"]
    result = invoke("query", "--db", str(db), *window, "--action", "accepted_login",
                    "--src-ip", "10.77.0.44")
    assert result.exit_code == 0, result.output
    rows = [json.loads(line) for line in result.output.splitlines() if line.strip()]
    assert len(rows) == 1 and rows[0]["user.name"] == "deploy"

    text = invoke("query", "--db", str(db), *window, "--text", "oracle")
    assert [json.loads(r)["user.name"] for r in text.output.splitlines()] == ["oracle"]

    assert invoke("query", "--db", str(db), *window, "--limit", "501").exit_code != 0
    assert invoke("query", "--db", str(db), "--since", "1fortnight").exit_code != 0
    too_long = invoke("query", "--db", str(db), "--since", "30d")
    assert too_long.exit_code == 2  # a range over 7 days is refused as a usage error
    assert "7 days" in too_long.output


def test_suppress_is_stored_and_applied_by_the_next_pipeline(tmp_path: Path) -> None:
    db = tmp_path / "e.sqlite"
    result = invoke("suppress", "SIEM-SSH-001", "--entity", "source.ip=10.77.0.44",
                    "--hours", "2", "--reason", "pentest window", "--db", str(db))
    assert result.exit_code == 0, result.output
    with EventStore(db) as store:
        [item] = store.get_state("suppressions")
        assert item["rule_id"] == "SIEM-SSH-001" and item["reason"] == "pentest window"
        assert item["until"] > datetime.now(UTC).timestamp()
    replay(db)
    with EventStore(db) as store:
        assert {a.rule_id for a in store.alerts()} == {"SIEM-SSH-002"}
        assert store.get_state("engine")["suppressed"] > 0


class _Receiver:
    def __init__(self) -> None:
        self.ids: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        ok = verify(request.content, secret="s3cret",
                    timestamp=int(request.headers["X-AEGIS-Timestamp"]),
                    signature=request.headers["X-AEGIS-Signature"])
        if request.headers["Authorization"] != "Bearer t0ken" or not ok:
            return httpx.Response(401)
        self.ids.append(json.loads(request.content)["alert_id"])
        return httpx.Response(202)


@pytest.fixture
def receiver(monkeypatch: pytest.MonkeyPatch) -> _Receiver:
    """Route the CLI's ingest client to an in-process receiver instead of the network."""
    app_ = _Receiver()

    def client(url: str, **kwargs):
        return IngestClient(url, transport=httpx.MockTransport(app_), **kwargs)

    monkeypatch.setattr(siem_cli, "IngestClient", client)
    return app_


def test_flush_sends_signed_alerts_once(tmp_path: Path, receiver: _Receiver) -> None:
    db = tmp_path / "e.sqlite"
    replay(db)
    env = {"AEGIS_INGEST_TOKEN": "t0ken", "AEGIS_INGEST_SECRET": "s3cret"}
    url = "https://aegis.test/api/v1/alerts/ingest"
    result = invoke("flush", "--db", str(db), "--url", url, env=env)
    assert result.exit_code == 0, result.output
    assert len(receiver.ids) == 2 and result.output.count("ok") == 2
    again = invoke("flush", "--db", str(db), "--url", url, env=env)
    assert "nothing to send" in again.output and len(receiver.ids) == 2


def test_replay_with_send_flushes(tmp_path: Path, receiver: _Receiver) -> None:
    env = {"AEGIS_INGEST_TOKEN": "t0ken", "AEGIS_INGEST_SECRET": "s3cret"}
    result = invoke("replay", str(FIXTURES / "siem" / "dvwa_access.log"), "--host", "dvwa",
                    "--format", "access", "--db", str(tmp_path / "e.sqlite"), "--send",
                    "--url", "https://aegis.test/api/v1/alerts/ingest", env=env)
    assert result.exit_code == 0, result.output
    assert receiver.ids


def test_flush_retry_refused_requeues(tmp_path: Path, receiver: _Receiver) -> None:
    db = tmp_path / "e.sqlite"
    replay(db)
    url = "https://aegis.test/api/v1/alerts/ingest"
    bad = {"AEGIS_INGEST_TOKEN": "wrong", "AEGIS_INGEST_SECRET": "s3cret"}
    good = {"AEGIS_INGEST_TOKEN": "t0ken", "AEGIS_INGEST_SECRET": "s3cret"}
    assert "refused" in invoke("flush", "--db", str(db), "--url", url, env=bad).output
    assert "nothing to send" in invoke("flush", "--db", str(db), "--url", url, env=good).output
    result = invoke("flush", "--db", str(db), "--url", url, "--retry-refused", env=good)
    assert "2 refused alert(s) re-queued" in result.output and len(receiver.ids) == 2


@pytest.mark.parametrize(
    ("args", "env", "message"),
    [
        ([], {}, "no ingest url"),
        (["--url", "https://aegis.test/x"], {"AEGIS_INGEST_TOKEN": "", "AEGIS_INGEST_SECRET": ""},
         "AEGIS_INGEST_TOKEN"),
        (["--url", "http://aegis.example.com/x"],
         {"AEGIS_INGEST_TOKEN": "t", "AEGIS_INGEST_SECRET": "s"}, "HTTPS is required"),
    ],
)
def test_flush_reports_operator_errors_cleanly(tmp_path: Path, args: list[str],
                                               env: dict[str, str], message: str) -> None:
    result = invoke("flush", "--db", str(tmp_path / "e.sqlite"), *args, env=env)
    assert result.exit_code == 2
    assert message in result.output
    assert not isinstance(result.exception, (RuntimeError, ValueError))


# --------------------------------------------------------------------------- config
def write(path: Path, data: dict) -> Path:
    path.write_text(json.dumps(data) if path.suffix == ".json" else _yaml(data), encoding="utf-8")
    return path


def _yaml(data: dict) -> str:
    import yaml

    return yaml.safe_dump(data)


def _source(**over) -> dict:
    return {"id": "auth", "type": "file", "path": "logs/auth.log", "host_alias": "lab-web-01",
            **over}


@pytest.mark.parametrize("suffix", [".yaml", ".json"])
def test_load_config_resolves_paths_against_the_config_file(tmp_path: Path, suffix: str) -> None:
    cfg_path = write(tmp_path / f"siem{suffix}", {
        "db_path": "state/events.sqlite",
        "sources": [_source()],
        "ingest": {"url": "https://aegis.test/api/v1/alerts/ingest"},
    })
    config = load_config(cfg_path)
    assert config.db == tmp_path / "state" / "events.sqlite"
    assert config.resolve(config.sources[0].path) == tmp_path / "logs" / "auth.log"
    assert config.ingest is not None and config.ingest.token_env == "AEGIS_INGEST_TOKEN"
    absolute = tmp_path / "abs.log"
    assert config.resolve(str(absolute)) == absolute


@pytest.mark.parametrize(
    ("data", "error"),
    [
        ({"sources": [_source(), _source()]}, ValueError),
        ({"sources": [_source(path=None)]}, ValueError),
        ({"sources": [_source(type="docker_logs", path=None)]}, ValueError),
        ({"sources": [_source(unknown_key=1)]}, ValidationError),
        ({"sources": [_source(host_alias="bad alias!")]}, ValidationError),
        ({"sources": [_source(type="docker_logs", container="--privileged")]}, ValidationError),
        ({"sources": [_source(format="xml")]}, ValidationError),
        ({"sources": [_source(log_file="../../etc/passwd x")]}, ValidationError),
        ({"ingest": {"url": "https://a.test/x", "servers": {"bad alias!": {}}}}, ValidationError),
        ({"ingest": {"url": "https://a.test/x", "servers": {"h": {"token": "inline"}}}},
         ValidationError),
        ({"queue_size": 1}, ValidationError),
        ({"surprise": True}, ValidationError),
    ],
)
def test_load_config_rejects_bad_input(tmp_path: Path, data: dict, error: type) -> None:
    with pytest.raises(error):
        load_config(write(tmp_path / "siem.yaml", data))


def test_ingest_credentials_come_only_from_the_environment(monkeypatch) -> None:
    ingest = IngestConfig(url="https://aegis.test/x", token_env="T_ENV", secret_env="S_ENV")
    monkeypatch.delenv("T_ENV", raising=False)
    monkeypatch.delenv("S_ENV", raising=False)
    with pytest.raises(RuntimeError, match="T_ENV"):
        ingest.credentials()
    monkeypatch.setenv("T_ENV", "tok")
    with pytest.raises(RuntimeError):
        ingest.credentials()  # the secret is required too
    monkeypatch.setenv("S_ENV", "sec")
    assert ingest.credentials() == ("tok", "sec")


def test_example_config_is_valid() -> None:
    config = load_config(Path(__file__).resolve().parents[1] / "config" / "siem.example.yaml")
    assert {s.type for s in config.sources} == {"file", "docker_logs", "docker_ps",
                                                "listen_ports"}


# --------------------------------------------------------------------------- monitor wiring
def test_monitor_builds_each_collector_type_with_its_saved_cursor(tmp_path: Path) -> None:
    config = SiemConfig(
        db_path="events.sqlite",
        sources=[
            SourceConfig(id="auth", type="file", path="logs/auth.log", format="auth",
                         host_alias="lab-web-01", log_alias="lab-logs", start_at="end"),
            SourceConfig(id="dvwa", type="docker_logs", container="dvwa", format="access",
                         host_alias="dvwa", initial_tail=50),
            SourceConfig(id="ps", type="docker_ps", host_alias="docker-lab"),
            SourceConfig(id="ports", type="listen_ports", host_alias="docker-lab",
                         proc_root=str(tmp_path / "proc")),
        ],
    )
    config.base_dir = tmp_path
    with EventStore(config.db) as store:
        store.set_state("cursor:auth", {"file_id": "1:2", "offset": 99, "fingerprint": ""})
        store.set_state("cursor:dvwa", {"ts": "2026-12-13T08:00:00Z", "ts_ns": 1, "seen": 1})

    monitor = Monitor(config)
    try:
        built = {source.id: collector for source, collector in monitor.collectors}
        tailer = built["auth"]
        assert isinstance(tailer, FileTailer)
        assert tailer.path == tmp_path / "logs" / "auth.log"
        assert tailer.cursor == {"file_id": "1:2", "offset": 99, "fingerprint": ""}
        assert (tailer.fmt, tailer.host, tailer.log_alias, tailer.start_at) == (
            "auth", "lab-web-01", "lab-logs", "end")
        docker = built["dvwa"]
        assert isinstance(docker, DockerLogCollector)
        assert (docker.container, docker.fmt, docker.initial_tail) == ("dvwa", "access", 50)
        assert docker.cursor and docker.cursor["ts_ns"] == 1
        assert isinstance(built["ps"], DockerPsSnapshotter)
        ports = built["ports"]
        assert isinstance(ports, ListenPortSnapshotter) and ports.proc_root == tmp_path / "proc"
        assert monitor.sender is None
        assert monitor.source_hosts == {"auth": "lab-web-01", "dvwa": "dvwa",
                                        "ps": "docker-lab", "ports": "docker-lab"}
    finally:
        monitor.store.close()


def test_build_collector_defaults_proc_root(tmp_path: Path) -> None:
    config = SiemConfig(db_path=str(tmp_path / "e.sqlite"))
    with EventStore(config.db) as store:
        collector = build_collector(
            SourceConfig(id="p", type="listen_ports", host_alias="h"), config, store)
    assert isinstance(collector, ListenPortSnapshotter)
    assert collector.proc_root == Path("/proc")


def test_monitor_wires_the_sender_from_ingest_config(tmp_path: Path, monkeypatch) -> None:
    config = SiemConfig(db_path=str(tmp_path / "e.sqlite"),
                        ingest=IngestConfig(url="https://aegis.test/api/v1/alerts/ingest"))
    monkeypatch.delenv("AEGIS_INGEST_TOKEN", raising=False)
    monkeypatch.delenv("AEGIS_INGEST_SECRET", raising=False)
    with pytest.raises(RuntimeError):
        Monitor(config)
    monkeypatch.setenv("AEGIS_INGEST_TOKEN", "t")
    monkeypatch.setenv("AEGIS_INGEST_SECRET", "s")
    monitor = Monitor(config)
    try:
        assert monitor.sender is not None
        default = monitor.sender.router.default
        assert default is not None and default.url == "https://aegis.test/api/v1/alerts/ingest"
    finally:
        monitor.stop()  # closes the sender's clients and the store


# --------------------------------------------------------------------------- ss fallback
SS_OUTPUT = """\
LISTEN 0      4096         0.0.0.0:22         0.0.0.0:*
LISTEN 0      511          127.0.0.1:8000     0.0.0.0:*
LISTEN 0      4096            [::]:3000          [::]:*
garbage
"""


def test_listen_ports_fall_back_to_ss_without_proc(tmp_path: Path, monkeypatch) -> None:
    import harness.siem.collectors as collectors

    calls: list[list[str]] = []
    outputs = [SS_OUTPUT, SS_OUTPUT + "LISTEN 0 128 0.0.0.0:4444 0.0.0.0:*\n"]

    def fake_run(argv: list[str], timeout: float) -> tuple[int, str, str]:
        calls.append(argv)
        return 0, outputs.pop(0), ""

    monkeypatch.setattr(collectors.shutil, "which", lambda name: "/usr/bin/ss")
    monkeypatch.setattr(collectors, "run_cmd", fake_run)
    snap = ListenPortSnapshotter("ports", "lab-web-01", proc_root=tmp_path / "no-proc")
    first = snap.poll()
    assert calls[0] == ["ss", "-ltnH"]
    assert sorted(r.preset["destination.port"] for r in first) == [22, 3000, 8000]  # type: ignore[index]
    assert {r.preset["event.action"] for r in first} == {"port_listening"}  # type: ignore[index]
    opened = snap.poll()
    assert [(r.preset["event.action"], r.preset["destination.port"])  # type: ignore[index]
            for r in opened] == [("port_opened", 4444)]


def test_listen_ports_without_proc_or_ss_emit_nothing(tmp_path: Path, monkeypatch) -> None:
    import harness.siem.collectors as collectors

    monkeypatch.setattr(collectors.shutil, "which", lambda name: None)
    snap = ListenPortSnapshotter("ports", "h", proc_root=tmp_path / "no-proc")
    assert snap.snapshot() is None and snap.poll() == []

    monkeypatch.setattr(collectors.shutil, "which", lambda name: "/usr/bin/ss")
    monkeypatch.setattr(collectors, "run_cmd", lambda argv, t: (1, "", "ss: not permitted"))
    assert snap.poll() == []
    assert snap.previous is None  # a failed probe must not become an empty baseline


# --------------------------------------------------------------------------- age retention
def test_retention_by_age_uses_ingest_time_not_event_time(tmp_path: Path) -> None:
    now = datetime.now(UTC)

    def record(origin: str, line: str, fmt: str, ingested: datetime) -> RawRecord:
        return RawRecord(source_id="s", line=line, fmt=fmt, host="lab-web-01", origin=origin,
                         received_at=ingested)

    old_line = "stale raw line ingested a month ago"
    # Event time in September, but ingested just now (a replayed or late-arriving log).
    replayed = ("Sep 15 08:01:02 lab-web-01 sshd[2211]: Failed password for invalid user admin "
                "from 10.77.0.44 port 51234 ssh2")
    with EventStore(tmp_path / "e.sqlite") as store:
        Pipeline(store).process([
            record("o1", old_line, "raw", now - timedelta(days=30)),
            record("o2", "fresh raw line", "raw", now),
            record("o3", replayed, "auth", now),
        ])
        assert store.count_events() == store.count_fts() == 3
        assert store.prune(max_age=timedelta(days=14)) == 1
        remaining = {b["event.original"] for b in store.iter_bodies()}
        assert remaining == {"fresh raw line", replayed}
        assert store.count_fts() == 2
        assert store.prune(max_age=timedelta(days=14)) == 0
