"""Layer 1 (issue #8) Done-Means: auth.log, nginx, DVWA and Juice Shop streams populate SQLite
and leave schema-valid, HMAC-signed ``siem_alert_v1`` payloads for ``POST /api/v1/alerts/ingest``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

import httpx
import pytest

from harness.siem.alerts import SiemAlertV1
from harness.siem.ingest import IngestClient, IngestSender, canonical_body, sign, verify
from harness.siem.pipeline import Pipeline, replay_file
from harness.siem.store import EventStore

jsonschema = pytest.importorskip("jsonschema")

FIXTURES = Path(__file__).parent / "fixtures"
CONTRACTS = Path(__file__).resolve().parents[2] / "docs" / "contracts"
TOKEN = "tok-lab-web-01-test"
SECRET = "sig-secret-test"
NOW = 1_797_000_000

STREAMS = [
    (FIXTURES / "logs" / "auth.log", "lab-web-01", "auth"),
    (FIXTURES / "siem" / "auth_admin.log", "lab-web-01", "auth"),
    (FIXTURES / "logs" / "nginx_access.log", "lab-web-02", "access"),
    (FIXTURES / "siem" / "dvwa_access.log", "dvwa", "access"),
    (FIXTURES / "siem" / "juice_shop_docker.log", "juice-shop", "docker"),
]


@pytest.fixture(scope="module")
def schema() -> dict:
    return json.loads((CONTRACTS / "siem_alert_v1.schema.json").read_text(encoding="utf-8"))


@pytest.fixture()
def populated(tmp_path: Path) -> EventStore:
    store = EventStore(tmp_path / "events.sqlite")
    pipeline = Pipeline(store, target_ips={"lab-web-01": "10.77.0.11", "lab-web-02": "10.77.0.12"})
    for path, host, fmt in STREAMS:
        replay_file(pipeline, path, host=host, fmt=fmt, log_alias="lab-logs")
    yield store
    store.close()


def _validator(schema: dict):
    return jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())


def test_every_stream_lands_in_events_and_fts(populated: EventStore) -> None:
    hosts = {b["host.name"] for b in populated.iter_bodies()}
    assert hosts == {"lab-web-01", "lab-web-02", "dvwa", "juice-shop"}
    assert populated.count_events() == populated.count_fts() > 50


def test_expected_rules_fire_per_stream(populated: EventStore) -> None:
    fired = {(a.host, a.rule_id) for a in populated.alerts(limit=500)}
    assert {
        ("lab-web-01", "SIEM-SSH-001"),
        ("lab-web-01", "SIEM-SSH-002"),
        ("lab-web-01", "SIEM-AUTH-010"),
        ("lab-web-01", "SIEM-AUTH-011"),
        ("lab-web-01", "SIEM-INJ-001"),
        ("lab-web-02", "NGINX-TRAV-001"),
        ("lab-web-02", "NGINX-SCAN-001"),
        ("dvwa", "NGINX-SQLI-001"),
        ("dvwa", "NGINX-XSS-001"),
        ("dvwa", "NGINX-SENS-001"),
        ("juice-shop", "NGINX-SQLI-001"),
        ("juice-shop", "NGINX-XSS-001"),
    } <= fired
    # Benign traffic from the management host never raises anything.
    assert not any("10.77.0.10" in a.entity for a in populated.alerts(limit=500))


def test_every_alert_payload_is_schema_valid(populated: EventStore, schema: dict) -> None:
    validator = _validator(schema)
    alerts = populated.alerts(limit=500)
    assert alerts
    for alert in alerts:
        errors = sorted(validator.iter_errors(alert.payload), key=str)
        assert not errors, (alert.rule_id, [e.message for e in errors])
        SiemAlertV1.model_validate(alert.payload)
        assert len(alert.payload["evidence_context"]["raw_excerpt"]) <= 20
        # Evidence binding: every cited event id exists in the store.
        cited = alert.payload["metadata"]["event_ids"]
        assert len(populated.get_events(cited)) == len(cited)


def test_payload_matches_the_contract_sample_shape(populated: EventStore) -> None:
    brute = next(a for a in populated.alerts(limit=500) if a.rule_id == "SIEM-SSH-002")
    payload = brute.payload
    assert payload["siem_source"] == "aegis-siem"
    assert payload["target"] == {"host_alias": "lab-web-01", "ip": "10.77.0.11",
                                 "service_hint": "ssh", "port_hint": 22}
    assert payload["actor"]["src_ip"] == "10.77.0.44"
    assert payload["actor"]["user"] == "deploy"
    assert payload["evidence_context"]["log_alias"] == "lab-logs"
    assert payload["evidence_context"]["log_file"] == "auth.log"
    assert payload["evidence_context"]["raw_excerpt"][-1].endswith(
        "Accepted password for deploy from 10.77.0.44 port 51330 ssh2")


def test_replay_is_idempotent(populated: EventStore) -> None:
    before = (populated.count_events(), [(a.alert_id, a.event_count)
                                         for a in populated.alerts(limit=500)])
    pipeline = Pipeline(populated)
    for path, host, fmt in STREAMS:
        # Plain re-run: the saved cursor says there is nothing new.
        assert replay_file(pipeline, path, host=host, fmt=fmt).received == 0
        # Lost cursor: every line is read again, but deterministic event ids make the store skip
        # them, and skipped events never reach the rule engine (no inflated alert counts).
        populated.set_state(f"cursor:replay:{host}:{path.name}", None)
        result = replay_file(pipeline, path, host=host, fmt=fmt, log_alias="lab-logs")
        assert result.received > 0
        assert result.stored == 0 and result.duplicates == result.received
        assert result.alerts_new == []
    after = (populated.count_events(), [(a.alert_id, a.event_count)
                                        for a in populated.alerts(limit=500)])
    assert before == after


def test_alert_ids_are_deterministic_across_stores(tmp_path: Path) -> None:
    ids = []
    for name in ("a", "b"):
        with EventStore(tmp_path / f"{name}.sqlite") as store:
            replay_file(Pipeline(store), FIXTURES / "logs" / "auth.log", host="lab-web-01")
            ids.append(sorted(a.alert_id for a in store.alerts()))
    assert ids[0] == ids[1]


# --------------------------------------------------------------------------- signing
def test_signature_is_hmac_sha256_over_timestamp_dot_body() -> None:
    body = b'{"alert_id":"x"}'
    expected = hmac.new(SECRET.encode(), b"1797000000." + body, hashlib.sha256).hexdigest()
    assert sign(body, secret=SECRET, timestamp=NOW) == f"v1={expected}"
    assert verify(body, secret=SECRET, timestamp=NOW, signature=f"v1={expected}", now=NOW + 299)
    assert not verify(body, secret=SECRET, timestamp=NOW, signature=f"v1={expected}", now=NOW + 301)
    assert not verify(body + b" ", secret=SECRET, timestamp=NOW, signature=f"v1={expected}",
                      now=NOW)


def test_https_is_required_except_local_dev() -> None:
    with pytest.raises(ValueError):
        IngestClient("http://aegis.example.com/api/v1/alerts/ingest", token=TOKEN, secret=SECRET)
    IngestClient("http://127.0.0.1:8000/api/v1/alerts/ingest", token=TOKEN, secret=SECRET).close()
    with pytest.raises(ValueError):
        IngestClient("http://127.0.0.1:8000/x", token=TOKEN, secret=SECRET,
                     allow_http_loopback=False)
    with pytest.raises(ValueError):
        IngestClient("https://aegis.example.com/x", token="", secret=SECRET)


class FakeLaravel:
    """Implements the receiving side of section 9.2 (ING-03/04/05) for the sender tests."""

    def __init__(self, schema: dict, *, fail_first: int = 0, status_override: int | None = None,
                 clock=lambda: NOW):
        self.validator = _validator(schema)
        self.seen: dict[str, dict] = {}
        self.requests: list[httpx.Request] = []
        self.fail_first = fail_first
        self.status_override = status_override
        self.clock = clock

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.fail_first:
            self.fail_first -= 1
            return httpx.Response(503, json={"error": "busy"})
        if self.status_override:
            return httpx.Response(self.status_override, json={"error": "nope"})
        if request.headers.get("Authorization") != f"Bearer {TOKEN}":
            return httpx.Response(401)
        raw = request.content  # verify over the raw body before parsing (ING-03)
        ts = int(request.headers["X-AEGIS-Timestamp"])
        if not verify(raw, secret=SECRET, timestamp=ts,
                      signature=request.headers["X-AEGIS-Signature"], now=int(self.clock())):
            return httpx.Response(401)
        payload = json.loads(raw)
        if list(self.validator.iter_errors(payload)):
            return httpx.Response(422)
        if payload["alert_id"] in self.seen:
            return httpx.Response(200, json={"status": "duplicate"})
        self.seen[payload["alert_id"]] = payload
        return httpx.Response(202, json={"status": "accepted"})


def _sender(store: EventStore, app: FakeLaravel, clock=lambda: NOW) -> IngestSender:
    client = IngestClient("https://aegis.test/api/v1/alerts/ingest", token=TOKEN, secret=SECRET,
                          transport=httpx.MockTransport(app), clock=clock)
    return IngestSender(store, client, clock=clock)


def test_outbox_delivers_signed_schema_valid_alerts(populated: EventStore, schema: dict) -> None:
    app = FakeLaravel(schema)
    total = len(populated.alerts(limit=500))
    results = _sender(populated, app).flush(limit=500)
    assert len(results) == total and all(r.status == 202 and r.delivered for r in results)
    assert len(app.seen) == total
    request = app.requests[0]
    assert request.url.path == "/api/v1/alerts/ingest"
    assert request.headers["X-AEGIS-Signature"].startswith("v1=")
    assert request.content == canonical_body(json.loads(request.content))
    # Nothing left to send; a second flush is a no-op.
    assert _sender(populated, app).flush() == []
    assert all(a.sent_at for a in populated.alerts(limit=500))


def test_duplicate_alert_id_counts_as_delivered(populated: EventStore, schema: dict) -> None:
    app = FakeLaravel(schema)
    alert = populated.alerts(limit=1)[0]
    app.seen[alert.alert_id] = alert.payload
    results = {r.alert_id: r for r in _sender(populated, app).flush(limit=500)}
    assert results[alert.alert_id].status == 200 and results[alert.alert_id].delivered


def test_transient_failure_is_retried_with_backoff(populated: EventStore, schema: dict) -> None:
    app = FakeLaravel(schema, fail_first=1)
    clock = [float(NOW)]
    sender = _sender(populated, app, clock=lambda: clock[0])
    first = sender.flush(limit=1)
    assert first[0].status == 503 and not first[0].delivered and not first[0].permanent
    retried = first[0].alert_id
    # Not due yet: the backoff keeps it out of the next immediate round.
    assert retried not in {r.alert_id for r in sender.flush(limit=500)}
    clock[0] += 10
    again = {r.alert_id: r for r in sender.flush(limit=500)}
    assert again[retried].delivered


def test_retry_is_resigned_with_a_fresh_timestamp(populated: EventStore, schema: dict) -> None:
    # The retry lands well past the 300 s window of the first attempt: it only verifies if the
    # sender signs again at send time instead of replaying the first attempt's headers.
    clock = [float(NOW)]
    app = FakeLaravel(schema, fail_first=1, clock=lambda: clock[0])
    sender = _sender(populated, app, clock=lambda: clock[0])
    first = sender.flush(limit=1)
    assert first[0].status == 503
    clock[0] += 600
    again = {r.alert_id: r for r in sender.flush(limit=500)}
    assert again[first[0].alert_id].status == 202
    attempts = [r for r in app.requests
                if json.loads(r.content)["alert_id"] == first[0].alert_id]
    assert len(attempts) == 2
    assert [int(r.headers["X-AEGIS-Timestamp"]) for r in attempts] == [NOW, NOW + 600]
    assert attempts[0].headers["X-AEGIS-Signature"] != attempts[1].headers["X-AEGIS-Signature"]


@pytest.mark.parametrize("status", [401, 403, 413, 422])
def test_permanent_refusal_is_recorded_and_not_retried(populated: EventStore, schema: dict,
                                                       status: int) -> None:
    app = FakeLaravel(schema, status_override=status)
    results = _sender(populated, app).flush(limit=500)
    assert results and all(r.permanent and r.status == status for r in results)
    assert _sender(populated, app).flush(limit=500) == []
    assert populated.retry_refused() == len(results)


def test_rate_limit_is_retried_not_refused(populated: EventStore, schema: dict) -> None:
    app = FakeLaravel(schema, status_override=429)
    results = _sender(populated, app).flush(limit=500)
    # 429 stops the round after the first request; the alert stays queued for a later retry.
    assert len(results) == 1
    assert results[0].status == 429 and not results[0].permanent and not results[0].delivered
    assert populated.retry_refused() == 0


# --------------------------------------------------------------------------- live monitor
def test_monitor_tails_detects_and_sends_in_real_time(tmp_path: Path, schema: dict) -> None:
    import time

    from harness.siem.config import SiemConfig, SourceConfig
    from harness.siem.monitor import Monitor

    log = tmp_path / "auth.log"
    log.write_text("", encoding="utf-8")
    config = SiemConfig(
        db_path=str(tmp_path / "events.sqlite"),
        sources=[SourceConfig(id="auth", type="file", path=str(log), format="auth",
                              host_alias="lab-web-01", log_alias="lab-logs",
                              log_file="auth.log", poll_seconds=0.05)],
    )
    app = FakeLaravel(schema)
    client = IngestClient("https://aegis.test/api/v1/alerts/ingest", token=TOKEN, secret=SECRET,
                          transport=httpx.MockTransport(app), clock=lambda: NOW)
    monitor = Monitor(config, client=client)
    monitor.start()
    try:
        lines = (FIXTURES / "logs" / "auth.log").read_text(encoding="utf-8").splitlines()
        with log.open("a", encoding="utf-8") as fh:
            for line in lines:
                fh.write(line + "\n")
                fh.flush()
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and len(app.seen) < 2:
            time.sleep(0.05)
    finally:
        monitor.stop()
    assert {p["rule"]["id"] for p in app.seen.values()} >= {"SIEM-SSH-001", "SIEM-SSH-002"}
    with EventStore(tmp_path / "events.sqlite") as store:
        assert store.count_events() == len(lines)
