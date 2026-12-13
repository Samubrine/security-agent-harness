"""Python-side hardening for issues #49 / #50 / #53: Tier 2 approval verification, argument and IPv6
validation, policy bounds, MCP classification, log-query quoting, triage-queue retries, LLM keys."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from harness.errors import ConfigError, EgressViolation
from harness.escalation.executors import (
    ApprovalRecord,
    LocalReversibleAdapter,
    execute_approved_action,
    receipt_digest,
    rollback_action,
    compute_approval_hmac,
)
from harness.escalation.models import ProposedAction
from harness.escalation.tiers import canonical_action_hash, validate_template_parameters
from harness.models import ScopeFile
from harness.policy.scope import generate_keypair, load_scope, sign_scope
from harness.util import atomic_write_json

NOW = datetime(2026, 12, 13, 8, 20, 0, tzinfo=UTC)
PARAMS = {"src_ip": "198.51.100.44", "port": 22, "ttl_seconds": 3600}


def _scope(tmp_path: Path) -> tuple[Path, Path, ScopeFile]:
    priv, pub = tmp_path / "priv.pem", tmp_path / "pub.pem"
    generate_keypair(priv, pub)
    raw = {
        "scope_id": "gov-hardening",
        "authorized_by": "owner",
        "networks": [{"cidr": "10.77.0.0/24", "include": ["10.77.0.11"]}],
        "filesystem": [],
        "aliases": {"lab-web-01": "net:10.77.0.11", "lab-logs": "fs:/tmp/logs"},
        "window": {"from": "2026-01-01T00:00:00Z", "to": "2027-01-01T00:00:00Z"},
        "dry_run": False,
    }
    path = tmp_path / "scope.json"
    atomic_write_json(path, sign_scope(ScopeFile.model_validate(raw), priv).model_dump(mode="json"))
    return path, pub, load_scope(path, public_key_path=pub, now=NOW)


def _action(expires: Any = None, **overrides: Any) -> ProposedAction:
    params: dict[str, Any] = {
        **PARAMS,
        "template_id": "block_ip_nftables",
        "tier": 2,
        "expires_at": (NOW + timedelta(minutes=15)).isoformat() if expires is None else expires,
    }
    params.update(overrides)
    return ProposedAction(
        action_id="act-hardening-1",
        action_type="block_source_ip",
        title="Block attacker",
        target_alias="lab-web-01",
        parameters=params,
        supporting_finding_ids=["f-1"],
        rationale="test",
        risk_level="MEDIUM",
        policy_verdict="ask",
        policy_reasons=["tier2_reversible_ask"],
        approval_status="pending",
        execution_result={"status": "not_executed", "executed_at": None, "output_summary": "pending", "artifact_sha256": None},
    )


def _approval(**overrides: Any) -> ApprovalRecord:
    fields: dict[str, Any] = {
        "approval_id": "apr-0001",
        "action_id": "act-hardening-1",
        "alert_id": "siem-1",
        "approved_by": "owner",
        "decision": "approved",
        "args_sha256": canonical_action_hash(
            action_type="block_source_ip", target_alias="lab-web-01", template_id="block_ip_nftables", params=PARAMS
        ),
        "decided_at": NOW + timedelta(minutes=1),
        "expires_at": NOW + timedelta(minutes=10),
        "password_confirmed": True,
    }
    fields.update(overrides)
    return ApprovalRecord(**fields)


LIVE_HMAC_SECRET = "s" * 32


def _run(tmp_path: Path, action: ProposedAction, approval: ApprovalRecord, **kw: Any):
    scope_path, pub, _ = _scope(tmp_path) if not (tmp_path / "scope.json").exists() else (
        tmp_path / "scope.json", tmp_path / "pub.pem", None)
    kw.setdefault("now", NOW + timedelta(minutes=2))
    kw.setdefault("evidence_ips", ["198.51.100.44"])
    if kw.get("dry_run") is False and "approval_hmac_secret" not in kw:
        # Live runs fail closed without an approval HMAC secret (#49), so sign the approval.
        kw["approval_hmac_secret"] = LIVE_HMAC_SECRET
        approval = approval.model_copy(update={"approval_hmac": compute_approval_hmac(approval, LIVE_HMAC_SECRET)})
    return execute_approved_action(action, approval, scope_path=scope_path, public_key_path=pub, **kw)


def test_naive_datetimes_fail_closed_instead_of_raising(tmp_path: Path) -> None:
    naive = _approval(decided_at=datetime(2026, 12, 13, 8, 21), expires_at=datetime(2026, 12, 13, 8, 30))
    receipt = _run(tmp_path, _action(), naive)
    assert receipt.status == "denied" and "approval_naive_timestamp" in receipt.policy_reasons
    receipt = _run(tmp_path, _action(expires="2026-12-13T08:35:00"), _approval())
    assert receipt.status == "denied" and "action_proposal_expiry_missing" in receipt.policy_reasons


def test_action_expires_at_is_required(tmp_path: Path) -> None:
    action = _action()
    del action.parameters["expires_at"]
    receipt = _run(tmp_path, action, _approval())
    assert receipt.status == "denied" and "action_proposal_expiry_missing" in receipt.policy_reasons


def test_decision_in_the_future_is_refused(tmp_path: Path) -> None:
    receipt = _run(tmp_path, _action(), _approval(decided_at=NOW + timedelta(minutes=5), expires_at=NOW + timedelta(minutes=9)))
    assert receipt.status == "denied" and "approval_decided_in_future" in receipt.policy_reasons


def test_approval_hmac_is_enforced_when_a_key_is_supplied(tmp_path: Path) -> None:
    key = "k" * 32
    unsigned = _run(tmp_path, _action(), _approval(), approval_hmac_secret=key)
    assert unsigned.status == "denied" and "approval_hmac_invalid" in unsigned.policy_reasons
    signed = _approval()
    signed = signed.model_copy(update={"approval_hmac": compute_approval_hmac(signed, key)})
    assert _run(tmp_path, _action(), signed, approval_hmac_secret=key).status == "executed"
    forged = signed.model_copy(update={"approved_by": "mallory"})
    assert _run(tmp_path, _action(), forged, approval_hmac_secret=key).status == "denied"


def test_live_execution_requires_state_dir_and_approval_is_single_use(tmp_path: Path) -> None:
    receipt = _run(tmp_path, _action(), _approval(), dry_run=False)
    assert receipt.status == "denied" and "state_dir_required_for_live_execution" in receipt.policy_reasons

    state = tmp_path / "state"
    adapter = LocalReversibleAdapter(state_dir=state)
    first = _run(tmp_path, _action(), _approval(), dry_run=False, adapter=adapter)
    assert first.status == "executed"
    second = _run(tmp_path, _action(), _approval(), dry_run=False, adapter=adapter)
    assert second.status == "denied" and "approval_already_consumed" in second.policy_reasons


def test_caller_rollback_params_are_recomputed(tmp_path: Path) -> None:
    action = _action(rollback_params={"target_alias": "lab-web-01", "src_ip": "203.0.113.9", "port": 22, "protocol": "tcp"})
    receipt = _run(tmp_path, action, _approval())
    assert receipt.status == "executed"
    assert receipt.rollback_params["src_ip"] == "198.51.100.44"


def test_rollback_verifies_receipt_hash_params_and_is_single_use(tmp_path: Path) -> None:
    state = tmp_path / "state"
    adapter = LocalReversibleAdapter(state_dir=state)
    receipt = _run(tmp_path, _action(), _approval(), dry_run=False, adapter=adapter)
    assert receipt.receipt_sha256 == receipt_digest(receipt)
    scope_path, pub = tmp_path / "scope.json", tmp_path / "pub.pem"

    tampered = receipt.model_copy(update={"rollback_params": {**receipt.rollback_params, "src_ip": "203.0.113.9"}})
    bad = rollback_action(tampered, scope_path=scope_path, public_key_path=pub, now=NOW)
    assert bad.status == "denied" and "receipt_integrity_mismatch" in bad.policy_reasons

    # Re-hashed but with out-of-contract parameters: re-validation must still refuse.
    evil_params = {**receipt.rollback_params, "src_ip": "127.0.0.1"}
    evil = receipt.model_copy(update={"rollback_params": evil_params})
    evil = evil.model_copy(update={"receipt_sha256": receipt_digest(evil)})
    refused = rollback_action(evil, scope_path=scope_path, public_key_path=pub, now=NOW)
    assert refused.status == "denied" and "rollback_params_invalid" in refused.policy_reasons

    no_state = rollback_action(receipt, scope_path=scope_path, public_key_path=pub, dry_run=False, now=NOW)
    assert no_state.status == "denied" and "state_dir_required_for_live_execution" in no_state.policy_reasons

    first = rollback_action(receipt, scope_path=scope_path, public_key_path=pub, dry_run=False, adapter=adapter, now=NOW)
    assert first.status == "rolled_back"
    again = rollback_action(receipt, scope_path=scope_path, public_key_path=pub, dry_run=False, adapter=adapter, now=NOW)
    assert again.status == "denied" and "receipt_already_rolled_back" in again.policy_reasons


def test_omitted_evidence_ips_do_not_bypass_gov04(tmp_path: Path) -> None:
    receipt = _run(tmp_path, _action(), _approval(), evidence_ips=None)
    assert receipt.status == "denied" and "ip_not_in_verified_evidence" in receipt.policy_reasons


@pytest.mark.parametrize("ip", ["::ffff:127.0.0.1", "::ffff:7f00:1", "::1", "127.0.0.1"])
def test_loopback_including_v4_mapped_is_protected(ip: str) -> None:
    result = validate_template_parameters(
        template_id="block_ip_nftables", action_type="block_source_ip", target_alias="lab-web-01",
        parameters={**PARAMS, "src_ip": ip}, evidence_ips=[ip],
    )
    assert not result.valid and "protected_loopback_or_special_ip" in result.reasons


def test_leading_dash_names_and_unlisted_networks_are_refused(tmp_path: Path) -> None:
    _, _, scope = _scope(tmp_path)

    def check(template: str, action_type: str, target: str, params: dict[str, Any]) -> list[str]:
        return validate_template_parameters(
            template_id=template, action_type=action_type, target_alias=target, parameters=params, scope=scope
        ).reasons

    assert "invalid_target_alias" in check("stop_lab_service", "stop_lab_service", "-rf", {"service_name": "lab-web-01", "ttl_seconds": 600})
    assert "invalid_service_name" in check("stop_lab_service", "stop_lab_service", "lab-web-01", {"service_name": "--privileged", "ttl_seconds": 600})
    assert "service_out_of_scope" in check("stop_lab_service", "stop_lab_service", "lab-web-01", {"service_name": "nginx", "ttl_seconds": 600})
    base = {"container_alias": "lab-web-01", "ttl_seconds": 600}
    assert "invalid_network_name" in check("isolate_container", "isolate_container", "lab-web-01", {**base, "network_name": "-host"})
    assert "network_not_allowlisted" in check("isolate_container", "isolate_container", "lab-web-01", {**base, "network_name": "bridge"})
    assert "container_alias_not_a_network_resource" in check(
        "isolate_container", "isolate_container", "lab-web-01", {**base, "container_alias": "lab-logs"}
    )
    assert check("isolate_container", "isolate_container", "lab-web-01", {**base, "network_name": "labnet"}) == []


def test_ipv6_blocks_use_the_v6_set() -> None:
    argv = LocalReversibleAdapter.build_apply_argv("block_ip_nftables", "lab-web-01", {**PARAMS, "src_ip": "2001:db8::5"})
    assert "blocked_tcp_v6" in argv
    argv = LocalReversibleAdapter.build_rollback_argv("unblock_ip_nftables", "lab-web-01", {"src_ip": "2001:db8::5", "protocol": "udp"})
    assert "blocked_udp_v6" in argv
    assert "blocked_tcp_v4" in LocalReversibleAdapter.build_apply_argv("block_ip_nftables", "lab-web-01", PARAMS)


# --- policy bounds -----------------------------------------------------------------------------


def test_port_ranges_are_merged_not_expanded() -> None:
    from harness.policy.ports import all_within, parse_port_spec

    assert parse_port_spec("80,81,82-90,85") == [(80, 90)]
    huge = ",".join(["1-65535"] * 200)
    assert all_within(huge, range(1, 65536))
    assert not all_within("1-65535", [80, 443])
    assert parse_port_spec(",".join(["80"] * 5000)) is None


def test_schema_recursion_is_capped() -> None:
    from harness.policy.arguments import schema_violation

    schema: dict[str, Any] = {"type": "object", "additionalProperties": True}
    node = schema
    value: dict[str, Any] = {}
    cursor = value
    for _ in range(200):
        node["properties"] = {"n": {"type": "object"}}
        node = node["properties"]["n"]
        cursor["n"] = {}
        cursor = cursor["n"]
    assert "nested more deeply" in (schema_violation(schema, value) or "")


# --- MCP ---------------------------------------------------------------------------------------


def test_mcp_without_declared_properties_is_closed_and_remote_is_classified() -> None:
    from harness.providers.mcp.provider import McpProvider

    local = McpProvider(provider_id="mcp:x", client=object(), tool_for={"a": "t"}, tool_arguments={"t": frozenset()})  # type: ignore[arg-type]
    assert local.spec.input_schema["additionalProperties"] is False
    assert local.spec.transport == "local_subprocess"
    remote = McpProvider(provider_id="mcp:y", client=object(), tool_for={"a": "t"}, trust_class="external_provider")  # type: ignore[arg-type]
    assert remote.spec.transport == "remote_service" and remote.spec.requires_network_egress


def test_remote_mcp_config_requires_allow_remote(tmp_path: Path, lab_environment: Any) -> None:
    import json
    import sys

    from harness.providers.mcp.config import load_mcp_providers
    from harness.runtime.runner import execute_run

    cfg = tmp_path / "mcp.json"
    cfg.write_text(json.dumps({"servers": [{
        "id": "mcp:ext", "command": ["python", "x.py"], "capabilities": {"a": "t"}, "trust_class": "external_provider"}]}))
    with pytest.raises(ConfigError, match="remote"):
        load_mcp_providers(cfg, root=tmp_path)
    cfg.write_text(json.dumps({"servers": [{
        "id": "mcp:ext", "command": ["python", "x.py"], "capabilities": {"a": "t"}, "endpoint": "https://example.com/mcp"}]}))
    with pytest.raises(ConfigError, match="remote"):
        load_mcp_providers(cfg, root=tmp_path)

    server = Path(__file__).resolve().parents[1] / "mcp_servers" / "asset_inventory.py"
    cfg.write_text(json.dumps({"servers": [{
        "id": "mcp:asset-inventory",
        "command": [sys.executable, str(server)],
        "capabilities": {"service.enumerate": "inventory_services"},
        "risk": "MEDIUM",
        "trust_class": "external_provider",
        "endpoint": "https://example.com/mcp",
    }]}))
    with pytest.raises(ConfigError, match="remote"):
        execute_run(lab_environment.request(
            objective="Check lab-web-01 versions.",
            skill="version_check",
            run_id="run-mcp-remote-deny",
            target_alias="lab-web-01",
            strict=True,
            mcp_config=cfg,
            allow_remote=False,
        ))
    artifacts = execute_run(lab_environment.request(
        objective="Check lab-web-01 versions.",
        skill="version_check",
        run_id="run-mcp-remote-allow",
        target_alias="lab-web-01",
        strict=True,
        mcp_config=cfg,
        allow_remote=True,
    ))
    assert artifacts.summary.status == "completed"
    egress = json.loads((artifacts.run_dir / "egress.json").read_text(encoding="utf-8"))
    mcp_egress = next(item for item in egress if item["provider"] == "mcp:asset-inventory")
    assert mcp_egress["permitted"] is True


# --- log query ---------------------------------------------------------------------------------


def _events_db(path: Path) -> Path:
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE events (rowid INTEGER PRIMARY KEY, timestamp TEXT, host TEXT, message TEXT, src_ip TEXT)")
    con.execute("CREATE VIRTUAL TABLE events_fts USING fts5(message, content='events', content_rowid='rowid')")
    rows = [("2026-12-13T08:00:00Z", "web-a", "failed password for root"), ("2026-12-13T08:01:00Z", "web-b", "failed password for admin")]
    for i, (ts, host, msg) in enumerate(rows, 1):
        con.execute("INSERT INTO events(rowid, timestamp, host, message) VALUES (?,?,?,?)", (i, ts, host, msg))
        con.execute("INSERT INTO events_fts(rowid, message) VALUES (?,?)", (i, msg))
    con.commit()
    con.close()
    return path


def test_fts_search_is_quoted_and_host_can_be_pinned(tmp_path: Path) -> None:
    from harness.models import Grant
    from harness.providers.base import ProviderRequest
    from harness.providers.log_query import LogQueryProvider, _fts5_quote

    assert _fts5_quote('a "b" NEAR') == '"a ""b"" NEAR"'
    db_path = _events_db(tmp_path / "e.sqlite")
    provider = LogQueryProvider(db_path=db_path)
    rows, total = provider._execute_sqlite_fallback(
        provider.db_path, since="2026-12-13T00:00:00Z", until="2026-12-14T00:00:00Z", limit=10,
        src_ip=None, host=None, category=None, action=None, user=None, search="password AND (",
    )
    assert (rows, total) == ([], 0)  # operator syntax is inert text, not an FTS5 syntax error
    rows, total = provider._execute_sqlite_fallback(
        provider.db_path, since="2026-12-13T00:00:00Z", until="2026-12-14T00:00:00Z", limit=10,
        src_ip=None, host=None, category=None, action=None, user=None, search="failed password",
    )
    assert total == 2

    grant = Grant(
        id="g-fs-pin",
        resource=f"fs:{tmp_path}",
        alias="lab-logs",
        capabilities=["fs.read", "log.query"],
        expires_at=NOW + timedelta(hours=1),
        origin="test",
        kind="fs",
    )
    pinned = LogQueryProvider(db_path=db_path, pinned_host="web-a")

    omitted = pinned.invoke(ProviderRequest.build(
        grant=grant,
        capability="log.query",
        args={"since": "2026-12-13T00:00:00Z", "until": "2026-12-14T00:00:00Z", "limit": 10, "search": "failed password"},
    ))
    assert omitted.exit_status == "completed"
    assert omitted.structured is not None
    assert omitted.structured["query"]["host"] == "web-a"
    assert omitted.structured["total_matched"] == 1
    assert [ev["host"] for ev in omitted.structured["events"]] == ["web-a"]

    matching = pinned.invoke(ProviderRequest.build(
        grant=grant,
        capability="log.query",
        args={"since": "2026-12-13T00:00:00Z", "until": "2026-12-14T00:00:00Z", "limit": 10, "host": "web-a"},
    ))
    assert matching.exit_status == "completed"
    assert matching.structured is not None and matching.structured["total_matched"] == 1

    mismatched = pinned.invoke(ProviderRequest.build(
        grant=grant,
        capability="log.query",
        args={"since": "2026-12-13T00:00:00Z", "until": "2026-12-14T00:00:00Z", "limit": 10, "host": "web-b"},
    ))
    assert mismatched.exit_status == "denied"
    assert "web-b" in (mismatched.error or "") and "web-a" in (mismatched.error or "")
    assert mismatched.gaps and mismatched.gaps[0].kind == "permission_denied"


def test_runner_wires_pinned_host_from_alert_target(
    tmp_path: Path, lab_environment: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json

    from harness.analysers.cve_match import VulnerabilitySnapshot
    from harness.escalation.models import SiemAlertPayload
    import harness.findings.filter as filter_mod
    from harness.findings.filter import investigate_alert
    from harness.models import Grant
    from harness.providers.base import ProviderRequest
    from harness.providers.log_query import LogQueryProvider
    from harness.runtime.runner import RunRequest, _build_registry

    db_path = _events_db(tmp_path / "e.sqlite")
    snap = VulnerabilitySnapshot.load(lab_environment.request(objective="x", skill="log_analysis", run_id="r").snapshot_path)

    for mode in ("live", "fixture", "auto"):
        req = RunRequest(
            objective="Investigate",
            skill="log_analysis",
            scope_path=lab_environment.scope_path,
            public_key_path=lab_environment.public_key,
            provider_mode=mode,
            events_db_path=db_path,
            alert_context={"target": {"host_alias": "web-a"}},
        )
        reg = _build_registry(req, snap, observations=lambda: [], run_id="r-pin")
        provider = reg.get("native:log_query")
        assert isinstance(provider, LogQueryProvider)
        assert provider.pinned_host == "web-a"

        grant = Grant(
            id="g-fs-rt",
            resource=f"fs:{tmp_path}",
            alias="lab-logs",
            capabilities=["fs.read", "log.query"],
            expires_at=NOW + timedelta(hours=1),
            origin="test",
            kind="fs",
        )
        denied = provider.invoke(ProviderRequest.build(
            grant=grant,
            capability="log.query",
            args={"since": "2026-12-13T00:00:00Z", "until": "2026-12-14T00:00:00Z", "limit": 10, "host": "web-b"},
        ))
        assert denied.exit_status == "denied"

    freeform_req = RunRequest(
        objective="Freeform",
        skill="log_analysis",
        scope_path=lab_environment.scope_path,
        public_key_path=lab_environment.public_key,
        events_db_path=db_path,
    )
    freeform_reg = _build_registry(freeform_req, snap, observations=lambda: [], run_id="r-free")
    assert freeform_reg.get("native:log_query").pinned_host is None  # type: ignore[attr-defined]

    alert_db = tmp_path / "alert_events.sqlite"
    con = sqlite3.connect(alert_db)
    con.execute("CREATE TABLE events (rowid INTEGER PRIMARY KEY, timestamp TEXT, host TEXT, message TEXT, src_ip TEXT)")
    con.execute(
        "INSERT INTO events(rowid, timestamp, host, message, src_ip) VALUES (1, ?, ?, ?, ?)",
        ("2026-12-13T08:15:10Z", "lab-web-02", "failed password for admin", "198.51.100.44"),
    )
    con.execute(
        "INSERT INTO events(rowid, timestamp, host, message, src_ip) VALUES (2, ?, ?, ?, ?)",
        ("2026-12-13T08:15:11Z", "lab-web-01", "failed password for decoy-user", "198.51.100.44"),
    )
    con.commit()
    con.close()

    alert = SiemAlertPayload.model_validate({
        "schema_version": "1.0",
        "alert_id": "siem-pin-001",
        "detected_at": "2026-12-13T08:15:22Z",
        "siem_source": "aegis-siem",
        "rule": {"id": "SIEM-SSH-001", "name": "SSH brute force", "category": "authentication", "severity": "medium"},
        "target": {"host_alias": "lab-web-02", "ip": "10.77.0.12"},
        "actor": {"src_ip": "198.51.100.44"},
        "evidence_context": {
            "log_alias": "lab-logs",
            "log_file": None,
            "event_count": 1,
            "window_seconds": 60,
            "raw_excerpt": ["failed password for admin"],
        },
    })
    captured_requests: list[RunRequest] = []
    real_execute_run = filter_mod.execute_run

    def _spy_execute_run(req: RunRequest) -> Any:
        captured_requests.append(req)
        return real_execute_run(req)

    monkeypatch.setattr(filter_mod, "execute_run", _spy_execute_run)
    result = investigate_alert(
        alert,
        scope_path=lab_environment.scope_path,
        public_key_path=lab_environment.public_key,
        root=lab_environment.root,
        runs_root=lab_environment.runs_root,
        provider_mode="live",
        log_root=tmp_path / "empty_logs",
        events_db_path=alert_db,
    )

    assert result.investigation is not None
    assert captured_requests and captured_requests[0].pinned_host == "lab-web-02"
    run_dir = lab_environment.runs_root / result.investigation.run_id
    obs_text = (run_dir / "observations.json").read_text(encoding="utf-8")
    assert "decoy-user" not in obs_text
    assert any(
        ex["provider"] == "native:log_query" and ex["exit_status"] == "completed"
        for ex in json.loads((run_dir / "executions.json").read_text(encoding="utf-8"))
    )


# --- triage queue / llm ------------------------------------------------------------------------


def test_failed_alert_can_be_retried_but_triaging_cannot(tmp_path: Path) -> None:
    from harness.escalation.router import AlertTriageQueue

    queue = AlertTriageQueue(tmp_path / "q.sqlite", max_runs_per_hour=5)
    assert queue.acquire("a-1", now=NOW) == (True, "acquired")
    ok, reason = queue.acquire("a-1", now=NOW)
    assert not ok and "duplicate" in reason
    queue.complete("a-1", status="failed", now=NOW)
    assert queue.acquire("a-1", now=NOW) == (True, "acquired")
    queue.complete("a-1", status="completed", run_id="run-1", now=NOW)
    assert not queue.acquire("a-1", now=NOW)[0]


def test_llm_client_key_precedence_null_usage_and_loopback(monkeypatch: pytest.MonkeyPatch) -> None:
    from harness.llm.client import OpenAICompatClient, _token_count, is_loopback

    for var in ("HARNESS_MODEL_API_KEY", "HARNESS_API_KEY", "OPENAI_API_KEY", "DEEPSEEK_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "openai")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "deepseek")
    client = OpenAICompatClient(base_url="https://api.deepseek.com/v1", model_id="m", allow_remote=True, backend="deepseek")
    assert client.api_key == "deepseek"
    assert _token_count(None, 7) == 7 and _token_count(12, 7) == 12
    assert is_loopback("http://[::ffff:127.0.0.1]:8080/v1") and is_loopback("http://127.0.0.2/v1")
    assert not is_loopback("http://0.0.0.0:8080")
    with pytest.raises(EgressViolation):
        OpenAICompatClient(base_url="http://203.0.113.5/v1", model_id="m")
