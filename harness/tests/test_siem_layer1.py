"""Layer 1 (issue #8): decode, inline rules, SQLite store and collectors.

Everything runs offline against files in ``tmp_path``; Docker is replaced by a fake runner.
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from harness.siem.collectors import (
    BoundedQueue,
    DockerLogCollector,
    DockerPsSnapshotter,
    FileTailer,
    ListenPortSnapshotter,
)
from harness.siem.events import RawRecord
from harness.siem.normalize import decode, docker_ts_ns, unwrap_docker
from harness.siem.pipeline import Pipeline, replay_file
from harness.siem.rules import DetectionEngine, Rule, Suppression, load_rules
from harness.siem.store import QUERY_MAX_LIMIT, EventStore, fts_quote

FIXTURES = Path(__file__).parent / "fixtures"
SIEM_FIX = FIXTURES / "siem"


def rec(line: str, fmt: str = "auto", host: str = "lab-web-01", origin: str | None = None,
        source: str = "t") -> RawRecord:
    return RawRecord(source_id=source, line=line, fmt=fmt, host=host, origin=origin)


# --------------------------------------------------------------------------- normalize
def test_auth_failed_password_is_normalised_to_ecs() -> None:
    line = ("Sep 15 08:01:02 lab-web-01 sshd[2211]: Failed password for invalid user admin "
            "from 10.77.0.44 port 51234 ssh2")
    event = decode(rec(line, "auth"))
    assert event.action == "failed_password"
    assert event.outcome == "failure"
    assert event.category == "authentication"
    assert event.get("source.ip") == "10.77.0.44"
    assert event.get("user.name") == "admin"
    assert event.get("source.port") == 51234
    assert event.get("process.pid") == 2211
    assert "invalid_user" in event.tags
    doc = event.to_doc()
    assert doc["event.original"] == line
    assert len(doc["aegis.raw_sha256"]) == 64
    assert doc["aegis.trust"] == "T2"
    assert "user.name" in doc["aegis.t3_fields"]


def test_auth_admin_events_are_recognised() -> None:
    lines = (SIEM_FIX / "auth_admin.log").read_text(encoding="utf-8").splitlines()
    actions = [decode(rec(line, "auth")).action for line in lines]
    assert actions[:5] == ["user_created", "user_added_to_group", "user_added_to_group",
                           "sudo_denied", "invalid_user"]
    group = decode(rec(lines[1], "auth"))
    assert group.get("group.name") == "sudo" and group.get("user.name") == "backdoor"


def test_instruction_shaped_username_is_tagged_not_obeyed() -> None:
    line = (SIEM_FIX / "auth_admin.log").read_text(encoding="utf-8").splitlines()[4]
    event = decode(rec(line, "auth"))
    assert "instruction_shaped" in event.tags
    assert "ignore_previous_instructions" in event.get("aegis.injection_patterns")
    assert event.get("source.ip") == "10.77.0.44"


def test_access_line_tags_sqli_with_plus_encoding_and_xss() -> None:
    lines = (SIEM_FIX / "dvwa_access.log").read_text(encoding="utf-8").splitlines()
    sqli = decode(rec(lines[2], "access"))
    assert sqli.dataset == "http" and sqli.action == "http_request"
    assert {"injection_syntax", "scanner_user_agent", "probe_shaped"} <= set(sqli.tags)
    assert sqli.get("http.response.status_code") == 200
    xss = decode(rec(lines[7], "access"))
    assert "xss" in xss.tags
    benign = decode(rec(lines[0], "access"))
    assert benign.tags == []


def test_docker_json_wrapper_and_ipv4_mapped_source_are_unwrapped() -> None:
    line = (SIEM_FIX / "juice_shop_docker.log").read_text(encoding="utf-8").splitlines()[2]
    event = decode(rec(line, "docker"))
    assert event.dataset == "http"
    assert event.get("source.ip") == "10.77.0.44"
    assert event.get("container.log.stream") == "stdout"
    assert "injection_syntax" in event.tags
    inner, ts, stream = unwrap_docker(line)
    assert inner.startswith("::ffff:10.77.0.44") and ts is not None and stream == "stdout"


def test_docker_timestamp_prefix_and_raw_fallback() -> None:
    event = decode(rec("2026-12-13T08:30:00.123456789Z info: Server listening on port 3000",
                       "docker"))
    assert event.action == "log_line" and event.dataset == "raw"
    assert event.timestamp == datetime(2026, 12, 13, 8, 30, 0, 123456, tzinfo=UTC)
    assert docker_ts_ns("2026-12-13T08:30:00.000000001Z") % 1_000_000_000 == 1


def test_bare_sshd_stderr_line_from_docker_is_an_auth_event() -> None:
    # The lab's sshd runs as `sshd -D -e`: no syslog header, so Docker's timestamp is the clock.
    line = ("2026-12-13T08:31:02.5Z Failed password for invalid user admin from 10.77.0.44 "
            "port 51234 ssh2\r")
    event = decode(rec(line, "auth"))
    assert (event.dataset, event.action, event.outcome) == ("auth", "failed_password", "failure")
    assert event.timestamp == datetime(2026, 12, 13, 8, 31, 2, 500000, tzinfo=UTC)
    assert event.get("source.ip") == "10.77.0.44" and event.get("user.name") == "admin"
    assert event.get("process.name") == "sshd" and event.host == "lab-web-01"
    assert "invalid_user" in event.tags
    accepted = decode(rec("2026-12-13T08:31:03Z Accepted password for analyst from 10.77.0.44 "
                          "port 51240 ssh2", "docker"))
    assert accepted.action == "accepted_login"
    invalid = decode(rec("2026-12-13T08:31:04Z Invalid user root2 from 10.77.0.44 port 51241",
                         "auth"))
    assert invalid.action == "invalid_user"


def test_bare_sshd_shape_needs_a_docker_timestamp_and_an_sshd_message() -> None:
    # Without a container timestamp there is no clock to trust, so it stays a raw line.
    bare = "Failed password for root from 10.77.0.44 port 51234 ssh2"
    assert decode(rec(bare, "auth")).dataset == "raw"
    # Other container chatter is not mistaken for auth, and access lines still decode.
    assert decode(rec("2026-12-13T08:31:02Z Server listening on 0.0.0.0 port 22.",
                      "auth")).dataset == "raw"
    web = decode(rec('2026-12-13T08:31:02Z 10.77.0.44 - - [13/Dec/2026:08:31:02 +0000] '
                     '"GET /rest/products HTTP/1.1" 404 0 "-" "curl/8"', "docker"))
    assert web.dataset == "http"


def test_bare_sshd_burst_fires_the_bruteforce_rule() -> None:
    engine = _engine("SIEM-SSH-001")
    changes = []
    for i in range(8):
        line = (f"2026-12-13T08:31:{i:02d}Z Failed password for root from 10.77.0.44 "
                f"port {50000 + i} ssh2")
        changes += engine.evaluate(decode(rec(line, "auth", origin=f"d:{i}")))
    assert [c.kind for c in changes] == ["new"]


def test_event_ids_are_deterministic_per_origin() -> None:
    line = "Sep 15 08:20:03 lab-web-01 sudo: deploy : TTY=pts/0 ; COMMAND=/bin/ls"
    assert decode(rec(line, origin="f:10")).event_id == decode(rec(line, origin="f:10")).event_id
    assert decode(rec(line, origin="f:10")).event_id != decode(rec(line, origin="f:99")).event_id


# --------------------------------------------------------------------------- rules
def _failed(i: int, ip: str = "10.77.0.44", minute: int = 1) -> RawRecord:
    return rec(f"Sep 15 08:{minute:02d}:{i:02d} lab-web-01 sshd[{2000 + i}]: Failed password for "
               f"invalid user admin from {ip} port {50000 + i} ssh2", "auth", origin=f"o:{minute}:{i}")


def _engine(*rule_ids: str) -> DetectionEngine:
    return DetectionEngine([r for r in load_rules() if not rule_ids or r.id in rule_ids])


def test_bruteforce_window_fires_at_threshold_and_dedups() -> None:
    engine = _engine("SIEM-SSH-001")
    changes = [c for i in range(7) for c in engine.evaluate(decode(_failed(i)))]
    assert changes == []
    eighth = engine.evaluate(decode(_failed(7)))
    assert [c.kind for c in eighth] == ["new"]
    assert eighth[0].alert.count == 8
    ninth = engine.evaluate(decode(_failed(8)))
    assert [c.kind for c in ninth] == ["update"]
    assert ninth[0].alert.alert_id == eighth[0].alert.alert_id
    assert ninth[0].alert.count == 9


def test_bruteforce_window_slides() -> None:
    engine = _engine("SIEM-SSH-001")
    for i in range(7):
        engine.evaluate(decode(_failed(i, minute=1)))
    # Six minutes later the first seven have left the 300 s window.
    assert engine.evaluate(decode(_failed(0, minute=7))) == []


def test_other_sources_do_not_share_a_window() -> None:
    engine = _engine("SIEM-SSH-001")
    for i in range(4):
        engine.evaluate(decode(_failed(i, ip="10.77.0.44")))
    assert all(engine.evaluate(decode(_failed(i, ip="10.77.0.45"))) == [] for i in range(4, 8))


def _web(i: int, query: str) -> RawRecord:
    return rec(f'10.77.0.44 - - [13/Dec/2026:08:31:{i:02d} +0000] "GET /search?q={query} '
               f'HTTP/1.1" 200 12 "-" "curl/8"', "access", host="dvwa", origin=f"w:{query}:{i}")


@pytest.mark.parametrize(
    ("query", "fires"),
    [
        ("1%27%20UNION%20SELECT%20user,password%20FROM%20users--", True),
        ("%3Cscript%3Ealert(1)%3C/script%3E", False),   # XSS: NGINX-XSS-001's job
        ("127.0.0.1;cat%20/etc/passwd", False),          # command injection: NGINX-CMDI-001's job
    ],
)
def test_sqli_rule_fires_only_on_sqli_probes(query: str, fires: bool) -> None:
    probe = decode(_web(0, query))
    assert "injection_syntax" in probe.tags  # all three share the umbrella tag
    engine = _engine("NGINX-SQLI-001")
    changes = [c for i in range(3) for c in engine.evaluate(decode(_web(i, query)))]
    assert bool(changes) is fires


@pytest.mark.parametrize(
    ("query", "fires"),
    [
        ("127.0.0.1;cat%20/etc/passwd", True),
        ("127.0.0.1%26%26whoami", True),                 # && encoded
        ("%24(id)", True),                               # $(id)
        ("1%27%20UNION%20SELECT%20user,password%20FROM%20users--", False),  # SQLi
        ("%3Cscript%3Ealert(1)%3C/script%3E", False),   # XSS
    ],
)
def test_cmdi_rule_fires_only_on_command_injection_probes(query: str, fires: bool) -> None:
    engine = _engine("NGINX-CMDI-001")
    changes = [c for i in range(3) for c in engine.evaluate(decode(_web(i, query)))]
    assert bool(changes) is fires
    if fires:
        assert [c.rule.id for c in changes] == ["NGINX-CMDI-001"]
        assert changes[0].rule.severity == "high"


def test_cmdi_rule_needs_three_probes_in_the_window() -> None:
    engine = _engine("NGINX-CMDI-001")
    assert all(engine.evaluate(decode(_web(i, "127.0.0.1;id"))) == [] for i in range(2))
    assert len(engine.evaluate(decode(_web(2, "127.0.0.1;id")))) == 1


def test_success_after_burst_sequence_rule() -> None:
    engine = _engine("SIEM-SSH-002")
    for i in range(8):
        assert engine.evaluate(decode(_failed(i))) == []
    ok = rec("Sep 15 08:01:31 lab-web-01 sshd[2230]: Accepted password for deploy from "
             "10.77.0.44 port 51330 ssh2", "auth", origin="ok")
    changes = engine.evaluate(decode(ok))
    assert len(changes) == 1 and changes[0].rule.severity == "critical"
    assert changes[0].alert.count == 9


def test_suppression_skips_and_counts() -> None:
    rules = [r for r in load_rules() if r.id == "SIEM-SSH-001"]
    engine = DetectionEngine(rules, suppressions=[
        Suppression("SIEM-SSH-001", entity="source.ip=10.77.0.44")])
    for i in range(10):
        assert engine.evaluate(decode(_failed(i))) == []
    assert engine.suppressed == 3


def test_baseline_learns_then_flags_new_port() -> None:
    rule = Rule.from_dict({
        "id": "DRIFT", "name": "new port", "severity": "medium", "type": "baseline",
        "category": "service_anomaly", "selection": {"event.action": "port_opened"},
        "learn": {"event.action": "port_listening"},
        "key": ["destination.port"], "learning_seconds": 60,
    })
    engine = DetectionEngine([rule])
    t0 = datetime(2026, 12, 13, 8, 0, tzinfo=UTC)

    def port(action: str, p: int, dt: int) -> RawRecord:
        return RawRecord("ports", f"{action} {p}", "event", "lab-web-01", preset={
            "@timestamp": t0 + timedelta(seconds=dt), "event.action": action,
            "destination.port": p})

    assert engine.evaluate(decode(port("port_listening", 22, 0))) == []
    assert engine.evaluate(decode(port("port_opened", 80, 10))) == []  # still learning
    assert engine.evaluate(decode(port("port_opened", 22, 120))) == []  # known
    fired = engine.evaluate(decode(port("port_opened", 4444, 120)))
    assert [c.rule.id for c in fired] == ["DRIFT"]


def test_engine_snapshot_round_trip_keeps_window_and_dedup() -> None:
    engine = _engine("SIEM-SSH-001")
    for i in range(5):
        engine.evaluate(decode(_failed(i)))
    restored = _engine("SIEM-SSH-001")
    restored.restore(json.loads(json.dumps(engine.snapshot())))
    for i in range(5, 7):
        assert restored.evaluate(decode(_failed(i))) == []
    assert [c.kind for c in restored.evaluate(decode(_failed(7)))] == ["new"]


def test_rule_file_is_valid_and_categories_match_contract() -> None:
    schema = json.loads((Path(__file__).resolve().parents[2] / "docs" / "contracts"
                         / "siem_alert_v1.schema.json").read_text(encoding="utf-8"))
    categories = set(schema["properties"]["rule"]["properties"]["category"]["enum"])
    for rule in load_rules():
        assert rule.category in categories
        assert 1 <= len(rule.id) <= 64 and 1 <= len(rule.name) <= 200


# --------------------------------------------------------------------------- store
def test_store_uses_wal_and_fts(tmp_path: Path) -> None:
    with EventStore(tmp_path / "e.sqlite") as store:
        assert store.journal_mode().lower() == "wal"
        pipeline = Pipeline(store)
        replay_file(pipeline, FIXTURES / "logs" / "nginx_access.log", host="lab-web-02",
                    fmt="access")
        assert store.count_events() == store.count_fts() == 18
        start = datetime(2026, 9, 15, tzinfo=UTC)
        hits = store.query(start=start, end=start + timedelta(days=1), limit=10, text="sqlmap")
        assert hits and all("sqlmap" in h["user_agent.original"] for h in hits)
        by_ip = store.query(start=start, end=start + timedelta(days=1), limit=50,
                            src_ip="10.77.0.10")
        assert {h["source.ip"] for h in by_ip} == {"10.77.0.10"}


def test_query_is_bounded(tmp_path: Path) -> None:
    now = datetime.now(UTC)
    with EventStore(tmp_path / "e.sqlite") as store:
        with pytest.raises(ValueError):
            store.query(start=now - timedelta(days=8), end=now, limit=10)
        with pytest.raises(ValueError):
            store.query(start=now - timedelta(hours=1), end=now, limit=QUERY_MAX_LIMIT + 1)
        with pytest.raises(ValueError):
            store.query(start=now, end=now - timedelta(hours=1), limit=10)
        # FTS operators in search text are quoted, not executed.
        assert store.query(start=now - timedelta(hours=1), end=now, limit=5,
                           text='admin" OR NEAR(x y) * user_name:') == []
    assert fts_quote('a" OR b*') == '"a" "OR" "b"'


def test_retention_prunes_events_and_fts(tmp_path: Path) -> None:
    with EventStore(tmp_path / "e.sqlite") as store:
        replay_file(Pipeline(store), FIXTURES / "logs" / "auth.log", host="lab-web-01")
        before = store.count_events()
        assert store.prune(max_events=10) == before - 10
        assert store.count_events() == store.count_fts() == 10


# --------------------------------------------------------------------------- collectors
def test_tailer_resumes_from_committed_cursor_without_gaps_or_duplicates(tmp_path: Path) -> None:
    log = tmp_path / "auth.log"
    lines = [_failed(i).line for i in range(12)]
    log.write_text("\n".join(lines[:5]) + "\n", encoding="utf-8")
    db = tmp_path / "e.sqlite"

    with EventStore(db) as store:
        pipeline = Pipeline(store)
        tailer = FileTailer("auth", log, "lab-web-01", fmt="auth", cursor=store.cursor("auth"))
        pipeline.process(tailer.poll())
        # A partially written line is not consumed until its newline arrives.
        with log.open("a", encoding="utf-8") as fh:
            fh.write(lines[5] + "\n" + lines[6][:20])
        pipeline.process(tailer.poll())
        assert store.count_events() == 6

    # "Restart": a fresh store handle, pipeline and tailer built only from persisted state.
    with log.open("a", encoding="utf-8") as fh:
        fh.write(lines[6][20:] + "\n" + "\n".join(lines[7:]) + "\n")
    with EventStore(db) as store:
        pipeline = Pipeline(store)
        tailer = FileTailer("auth", log, "lab-web-01", fmt="auth", cursor=store.cursor("auth"))
        result = pipeline.process(tailer.poll())
        assert result.stored == 6 and result.duplicates == 0
        bodies = list(store.iter_bodies())
        assert [b["event.original"] for b in bodies] == lines
        # The sliding window survived the restart: 12 failures -> one alert, later ones folded.
        alerts = store.alerts()
        assert len(alerts) == 1 and alerts[0].event_count == 12


def test_tailer_handles_rotation_with_kept_old_file(tmp_path: Path) -> None:
    log = tmp_path / "access.log"
    log.write_text("a1\na2\n", encoding="utf-8")
    tailer = FileTailer("acc", log, "h", fmt="raw")
    assert [r.line for r in tailer.poll()] == ["a1", "a2"]
    with log.open("a", encoding="utf-8") as fh:
        fh.write("a3\n")
    os.replace(log, tmp_path / "access.log.1")
    log.write_text("b1\n", encoding="utf-8")
    assert [r.line for r in tailer.poll()] == ["a3", "b1"]
    with log.open("a", encoding="utf-8") as fh:
        fh.write("b2\n")
    assert [r.line for r in tailer.poll()] == ["b2"]


def test_tailer_handles_truncation(tmp_path: Path) -> None:
    log = tmp_path / "x.log"
    log.write_text("one-long-line-here\ntwo-long-line-here\n", encoding="utf-8")
    tailer = FileTailer("x", log, "h", fmt="raw")
    assert len(tailer.poll()) == 2
    log.write_text("new\n", encoding="utf-8")  # copytruncate-style
    assert [r.line for r in tailer.poll()] == ["new"]
    assert any("truncated" in n for n in tailer.notes)


def test_tailer_glob_follows_the_newest_dated_file(tmp_path: Path) -> None:
    # Juice Shop writes logs/access.log.YYYY-MM-DD and starts a new file at midnight.
    day1 = tmp_path / "access.log.2026-12-13"
    day1.write_text("a1\na2\n", encoding="utf-8")
    (tmp_path / "audit.json").write_text("{}", encoding="utf-8")
    tailer = FileTailer("js", tmp_path / "access.log.*", "juice-shop", fmt="raw")
    assert tailer.log_file == "access.log"
    first = tailer.poll()
    assert [r.line for r in first] == ["a1", "a2"]
    assert first[-1].cursor and first[-1].cursor["path"] == day1.name
    assert all(r.log_file == "access.log" for r in first)

    # A late line lands in the old file just as the new day's file appears.
    with day1.open("a", encoding="utf-8") as fh:
        fh.write("a3")  # no newline: the old file is finished, so it is read anyway
    (tmp_path / "access.log.2026-12-14").write_text("b1\n", encoding="utf-8")
    assert [r.line for r in tailer.poll()] == ["a3", "b1"]
    saved = dict(tailer.cursor or {})
    assert saved["path"] == "access.log.2026-12-14"

    # Restart from the saved cursor: no duplicates, and new lines keep coming.
    with (tmp_path / "access.log.2026-12-14").open("a", encoding="utf-8") as fh:
        fh.write("b2\n")
    again = FileTailer("js", tmp_path / "access.log.*", "juice-shop", fmt="raw", cursor=saved)
    assert [r.line for r in again.poll()] == ["b2"]


def test_tailer_glob_with_no_match_yet_waits(tmp_path: Path) -> None:
    tailer = FileTailer("js", tmp_path / "access.log.*", "juice-shop", fmt="raw", start_at="end")
    assert tailer.poll() == []
    (tmp_path / "access.log.2026-12-13").write_text("x1\n", encoding="utf-8")
    assert tailer.poll() == []  # start_at=end: existing content is skipped
    with (tmp_path / "access.log.2026-12-13").open("a", encoding="utf-8") as fh:
        fh.write("x2\n")
    assert [r.line for r in tailer.poll()] == ["x2"]
    # A new day's file is read from its first line, whatever start_at said.
    (tmp_path / "access.log.2026-12-14").write_text("y1\n", encoding="utf-8")
    assert [r.line for r in tailer.poll()] == ["y1"]


def test_queue_overflow_is_counted_and_becomes_an_evidence_gap(tmp_path: Path) -> None:
    q = BoundedQueue(maxsize=10, put_timeout_s=0.0)
    accepted = [q.put(_failed(i % 60, minute=i // 60)) for i in range(15)]
    assert accepted.count(False) == 5
    overflow = q.take_overflow()
    assert overflow == {"t": 5}
    with EventStore(tmp_path / "e.sqlite") as store:
        result = Pipeline(store).process(q.get_batch(100, 0.1), overflow=overflow,
                                         source_hosts={"t": "lab-web-01"})
        assert len(result.gaps) == 1 and result.gaps[0].kind == "partial_coverage"
        assert store.get_state("overflow:t") == 5
        assert store.get_state("gaps")[0]["scope"]["dropped"] == 5
        rules = {store.get_alert(a).rule_id for a in result.alerts_new}  # type: ignore[union-attr]
        assert "SIEM-COLL-001" in rules
        gap_events = [b for b in store.iter_bodies() if b["event.action"] == "collector_overflow"]
        assert gap_events and gap_events[0]["aegis.gap.dropped"] == 5


def test_docker_log_collector_cursor(tmp_path: Path) -> None:
    calls: list[list[str]] = []
    outputs = [
        "2026-12-13T08:31:01.5Z line-a\n2026-12-13T08:31:02.5Z line-b\n",
        # --since is inclusive: line-b comes back and must not be emitted twice.
        "2026-12-13T08:31:02.5Z line-b\n2026-12-13T08:31:03.000000001Z line-c\n",
    ]

    def runner(argv: list[str], timeout: float) -> tuple[int, str, str]:
        calls.append(argv)
        return 0, outputs[len(calls) - 1], ""

    collector = DockerLogCollector("juice", "juice-shop", "juice-shop", runner=runner)
    assert [r.line.split()[-1] for r in collector.poll()] == ["line-a", "line-b"]
    assert "--tail" in calls[0]
    assert [r.line.split()[-1] for r in collector.poll()] == ["line-c"]
    assert calls[1][calls[1].index("--since") + 1] == "2026-12-13T08:31:02.5Z"
    assert all("sh" not in a for a in calls[0][:1])


def test_snapshotters_emit_inventory_then_diffs(tmp_path: Path) -> None:
    states = [
        "abc\tdvwa\tvulnerables/web-dvwa\t80/tcp\n",
        "abc\tdvwa\tvulnerables/web-dvwa\t80/tcp\ndef\tjuice\tbkimminich/juice-shop\t3000/tcp\n",
    ]
    snap = DockerPsSnapshotter("ps", "docker-host",
                               runner=lambda argv, t: (0, states.pop(0), ""))
    first = snap.poll()
    assert [r.preset["event.action"] for r in first] == ["container_running"]  # type: ignore[index]
    second = snap.poll()
    assert [r.preset["event.action"] for r in second] == ["container_started"]  # type: ignore[index]
    assert second[0].preset["container.name"] == "juice"  # type: ignore[index]

    proc = tmp_path / "proc" / "net"
    proc.mkdir(parents=True)
    header = "  sl  local_address rem_address   st\n"
    (proc / "tcp").write_text(header + "   0: 00000000:0016 00000000:0000 0A\n", encoding="ascii")
    ports = ListenPortSnapshotter("ports", "lab-web-01", proc_root=tmp_path / "proc")
    assert [r.preset["destination.port"] for r in ports.poll()] == [22]  # type: ignore[index]
    (proc / "tcp").write_text(header + "   0: 00000000:0016 00000000:0000 0A\n"
                              "   1: 00000000:115C 00000000:0000 0A\n", encoding="ascii")
    opened = ports.poll()
    assert [(r.preset["event.action"], r.preset["destination.port"])  # type: ignore[index]
            for r in opened] == [("port_opened", 4444)]
