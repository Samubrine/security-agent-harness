"""Issue #13 tests: Layer 3 EscalationEngine, 4-tier governance gating, Tier 2 reversible
executors & rollback, Tier 3 hard execution refusal (T-09), and template parameter allowlist
validation (T-12, GOV-01..06, APR-02..03).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from harness.artifacts import ArtifactStore
from harness.cli import app as cli_app
from harness.escalation.engine import EscalationEngine
from harness.escalation.executors import (
    ActionExecutionReceipt,
    ApprovalRecord,
    LocalReversibleAdapter,
    RollbackReceipt,
    execute_approved_action,
    rollback_action,
)
from harness.escalation.models import SiemAlertPayload
from harness.escalation.tiers import validate_template_parameters
from harness.models import Claim, EvidenceRef, Finding, Observation, ScopeFile
from harness.policy.scope import generate_keypair, load_scope, sign_scope
from harness.util import atomic_write_json


def _signed_scope(tmp_path: Path) -> tuple[Path, Path, ScopeFile]:
    priv = tmp_path / "priv.pem"
    pub = tmp_path / "pub.pem"
    log_dir = tmp_path / "logs"
    log_dir.mkdir(exist_ok=True)
    generate_keypair(priv, pub)
    raw = {
        "scope_id": "test-layer3-scope",
        "authorized_by": "owner",
        "networks": [{"cidr": "10.77.0.0/24", "include": ["10.77.0.11", "10.77.0.12"]}],
        "filesystem": [str(log_dir)],
        "aliases": {
            "lab-web-01": "net:10.77.0.11",
            "lab-web-02": "net:10.77.0.12",
            "lab-logs": f"fs:{log_dir}",
        },
        "window": {"from": "2026-01-01T00:00:00Z", "to": "2027-01-01T00:00:00Z"},
        "dry_run": False,
    }
    signed = sign_scope(ScopeFile.model_validate(raw), priv)
    scope_path = tmp_path / "scope.signed.json"
    atomic_write_json(scope_path, signed.model_dump(mode="json"))
    loaded = load_scope(scope_path, public_key_path=pub)
    return scope_path, pub, loaded


def _sample_alert(**overrides: Any) -> SiemAlertPayload:
    base: dict[str, Any] = {
        "schema_version": "1.0",
        "alert_id": "siem-20261213-l3-01",
        "detected_at": "2026-12-13T08:15:22Z",
        "siem_source": "aegis-siem",
        "rule": {
            "id": "SIEM-SSH-001",
            "name": "Repeated SSH authentication failures",
            "category": "authentication",
            "severity": "high",
        },
        "target": {
            "host_alias": "lab-web-01",
            "ip": "10.77.0.11",
            "service_hint": "sshd",
            "port_hint": 22,
        },
        "actor": {"src_ip": "198.51.100.44", "user": "deploy"},
        "evidence_context": {
            "log_alias": "lab-logs",
            "log_file": "auth.log",
            "event_count": 18,
            "window_seconds": 60,
            "raw_excerpt": [
                "Dec 13 08:14:25 lab-web-01 sshd[412]: Failed password for deploy from 198.51.100.44 port 54321 ssh2"
            ],
        },
    }
    base.update(overrides)
    return SiemAlertPayload.model_validate(base)


def _sample_ssh_findings(run_id: str = "run-20261213T081524-7a9c") -> tuple[list[Finding], dict[str, Observation]]:
    ref = EvidenceRef(
        artifact="sha256:" + "1" * 64,
        byte_start=0,
        byte_end=120,
        media_type="text/x-authlog",
    )
    obs_auth = Observation(
        id="o-auth-01",
        run_id=run_id,
        execution_id="x-1",
        provider="native:logfile",
        parser="auth_log",
        parser_version="0.1.0",
        kind="auth_summary",
        value={
            "target": "lab-web-01",
            "top_source": "198.51.100.44",
            "top_source_failures": 18,
            "burst_detected": True,
            "success_after_burst": True,
            "user": "deploy",
            "window": "2026-12-13T08:14:25Z..2026-12-13T08:15:15Z",
        },
        evidence=[ref],
        taint="T2",
    )
    obs_vuln = Observation(
        id="o-vuln-01",
        run_id=run_id,
        execution_id="x-2",
        provider="native:cve_matcher",
        parser="vuln_json",
        parser_version="0.1.0",
        kind="vulnerability_match",
        value={
            "target": "lab-web-01",
            "product": "openssh",
            "version": "8.2p1",
            "cve": "CVE-2023-38408",
            "cvss": 9.8,
        },
        evidence=[ref],
        taint="T1",
    )
    f_brute = Finding(
        id="f-brute-01",
        run_id=run_id,
        title="Credential brute force against the authentication service",
        status="confirmed",
        severity="high",
        claims=[
            Claim(
                id="c-1",
                statement="Credential brute force: 18 failed logins from 198.51.100.44.",
                assertion="rule_derived",
                rule_id="auth_bruteforce",
                supports=["o-auth-01"],
                confidence="high",
            ),
            Claim(
                id="c-2",
                statement="A successful authentication from 198.51.100.44 follows the burst.",
                assertion="rule_derived",
                rule_id="auth_success_after_burst",
                supports=["o-auth-01"],
                confidence="medium",
            ),
        ],
        skill="entry_point",
    )
    f_cve = Finding(
        id="f-cve-01",
        run_id=run_id,
        title="openssh 8.2p1 is inside the range of CVE-2023-38408",
        status="possible",
        severity="critical",
        cve=["CVE-2023-38408"],
        cpe=["cpe:/a:openbsd:openssh:8.2p1"],
        claims=[
            Claim(
                id="c-3",
                statement="CVE-2023-38408 applies to openssh 8.2p1.",
                assertion="rule_derived",
                rule_id="vulnerability_match_recorded",
                supports=["o-vuln-01"],
                confidence="high",
            )
        ],
        skill="entry_point",
    )
    return [f_brute, f_cve], {"o-auth-01": obs_auth, "o-vuln-01": obs_vuln}


# ---------------------------------------------------------------------------
# 1. Tier 0 & Tier 1 Auto-Execution + False-Positive Gate
# ---------------------------------------------------------------------------


def test_tier0_and_tier1_auto_execute_with_sha256_artifacts(tmp_path: Path) -> None:
    _, _, scope = _signed_scope(tmp_path)
    run_id = "run-20261213T081524-7a9c"
    store = ArtifactStore(tmp_path / "run", run_id)
    alert = _sample_alert()
    findings, observations = _sample_ssh_findings(run_id)
    engine = EscalationEngine()

    status, section = engine.escalate(
        alert=alert,
        disposition="confirmed_threat",
        overall_severity="critical",
        findings=findings,
        observations=observations,
        run_id=run_id,
        scope=scope,
        store=store,
    )

    assert status == "awaiting_approval"
    assert section.triggered is True
    assert section.governance_mode == "awaiting_user_approval"

    tier0 = [a for a in section.proposed_actions if a.parameters.get("tier") == 0]
    tier1 = [a for a in section.proposed_actions if a.parameters.get("tier") == 1]
    assert len(tier0) >= 2  # create_incident_record + enrich_cve_advisory
    assert len(tier1) >= 2  # tag_host_risk + notify_admin

    for act in [*tier0, *tier1]:
        assert act.risk_level == "LOW"
        assert act.policy_verdict == "allow"
        assert act.approval_status == "auto_approved"
        assert act.execution_result.status == "executed"
        assert act.execution_result.executed_at is not None
        assert act.execution_result.artifact_sha256 is not None
        assert act.execution_result.artifact_sha256.startswith("sha256:")
        # Verify the recorded audit artifact actually exists in ArtifactStore
        assert store.get(act.execution_result.artifact_sha256)

    # Layer 3 MUST NOT trigger on false_positive / inconclusive
    fp_status, fp_section = engine.escalate(
        alert=alert,
        disposition="false_positive",
        overall_severity="none",
        findings=[],
        observations={},
        run_id=run_id,
        scope=scope,
    )
    assert fp_status == "filtered_noise"
    assert fp_section.triggered is False
    assert fp_section.governance_mode == "not_triggered"
    assert fp_section.proposed_actions == []


# ---------------------------------------------------------------------------
# 2. Tier 2 Pause -> Approved Execution -> Rollback + Expiry/Hash Guards
# ---------------------------------------------------------------------------


def test_tier2_pauses_then_executes_on_valid_approval_and_rolls_back(tmp_path: Path) -> None:
    scope_path, pub, scope = _signed_scope(tmp_path)
    run_id = "run-20261213T081524-7a9c"
    now = datetime(2026, 12, 13, 8, 20, 0, tzinfo=UTC)
    alert = _sample_alert()
    findings, observations = _sample_ssh_findings(run_id)
    engine = EscalationEngine()

    status, section = engine.escalate(
        alert=alert,
        disposition="confirmed_threat",
        overall_severity="high",
        findings=findings,
        observations=observations,
        run_id=run_id,
        scope=scope,
        now=now,
    )
    assert status == "awaiting_approval"

    tier2_actions = [a for a in section.proposed_actions if a.parameters.get("tier") == 2]
    assert len(tier2_actions) >= 2  # block_ip_nftables + revoke_session
    block_action = next(a for a in tier2_actions if a.action_type == "block_source_ip")
    assert block_action.risk_level == "MEDIUM"
    assert block_action.policy_verdict == "ask"
    assert block_action.approval_status == "pending"
    assert block_action.execution_result.status == "not_executed"
    assert block_action.parameters["template_id"] == "block_ip_nftables"
    assert block_action.parameters["ttl_seconds"] == 3600
    assert block_action.parameters["rollback_action"] == "unblock_ip_nftables"
    assert block_action.parameters["rollback_params"]["src_ip"] == "198.51.100.44"
    assert block_action.parameters["args_sha256"].startswith("sha256:")

    # Valid Owner approval executes Tier 2 cleanly via LocalReversibleAdapter
    from harness.escalation.executors import compute_approval_hmac

    hmac_secret = "test-tier2-hmac-secret"
    approval = ApprovalRecord(
        approval_id="apr-0001",
        action_id=block_action.action_id,
        alert_id=alert.alert_id,
        approved_by="owner@aegis.local",
        decision="approved",
        args_sha256=block_action.parameters["args_sha256"],
        decided_at=now + timedelta(minutes=1),
        expires_at=now + timedelta(minutes=15),
        password_confirmed=True,
    )
    approval = approval.model_copy(update={"approval_hmac": compute_approval_hmac(approval, hmac_secret)})
    state_dir = tmp_path / "containment-state"
    adapter = LocalReversibleAdapter(state_dir=state_dir)
    receipt = execute_approved_action(
        block_action,
        approval,
        scope_path=scope_path,
        public_key_path=pub,
        evidence_ips=["198.51.100.44"],
        dry_run=False,
        adapter=adapter,
        approval_hmac_secret=hmac_secret,
        now=now + timedelta(minutes=2),
    )
    assert receipt.status == "executed"
    assert receipt.policy_verdict == "allow"
    assert receipt.tier == 2
    assert receipt.rollback_action == "unblock_ip_nftables"
    assert receipt.rollback_due_at == now + timedelta(minutes=2, seconds=3600)
    assert receipt.command_preview[0] == "nft"
    assert "198.51.100.44" in receipt.command_preview
    assert list(state_dir.glob("active-*.json"))

    # Rollback reverses the executed Tier 2 action and produces an immutable RollbackReceipt
    rb = rollback_action(
        receipt,
        scope_path=scope_path,
        public_key_path=pub,
        dry_run=False,
        adapter=adapter,
        now=now + timedelta(minutes=10),
    )
    assert rb.status == "rolled_back"
    assert rb.policy_verdict == "allow"
    assert rb.rollback_action == "unblock_ip_nftables"
    assert "delete" in rb.command_preview
    assert list(state_dir.glob("rollback-*.json"))


def test_tier2_rejects_expired_ttl_tampered_args_and_unapproved_force(tmp_path: Path) -> None:
    scope_path, pub, scope = _signed_scope(tmp_path)
    now = datetime(2026, 12, 13, 8, 20, 0, tzinfo=UTC)
    engine = EscalationEngine()

    # Force-executing Tier 2 without approval is refused by EscalationEngine (T-09)
    forced = engine.evaluate_proposal(
        action_type="block_source_ip",
        template_id="block_ip_waf",
        title="Force block",
        target_alias="lab-web-02",
        parameters={"src_ip": "198.51.100.44", "port": 80, "ttl_seconds": 1800},
        supporting_finding_ids=["f-1"],
        rationale="Attempted bypass",
        valid_finding_ids={"f-1"},
        scope=scope,
        evidence_ips=["198.51.100.44"],
        force_execute=True,
        now=now,
    )
    assert forced.policy_verdict == "deny"
    assert forced.approval_status == "denied_by_policy"
    assert forced.execution_result.status == "not_executed"

    # Normal Tier 2 proposal
    proposed = engine.evaluate_proposal(
        action_type="block_source_ip",
        template_id="block_ip_waf",
        title="Block WAF IP",
        target_alias="lab-web-02",
        parameters={"src_ip": "198.51.100.44", "port": 80, "ttl_seconds": 1800},
        supporting_finding_ids=["f-1"],
        rationale="WAF block for SQLi",
        valid_finding_ids={"f-1"},
        scope=scope,
        evidence_ips=["198.51.100.44"],
        now=now,
    )
    assert proposed.approval_status == "pending"

    # 1. Expired approval (> 15 min) rejected (APR-03)
    expired_approval = ApprovalRecord(
        approval_id="apr-exp",
        action_id=proposed.action_id,
        alert_id="siem-exp-1",
        approved_by="owner@aegis.local",
        decision="approved",
        args_sha256=proposed.parameters["args_sha256"],
        decided_at=now,
        expires_at=now + timedelta(minutes=15),
        password_confirmed=True,
    )
    res_exp = execute_approved_action(
        proposed,
        expired_approval,
        scope_path=scope_path,
        public_key_path=pub,
        evidence_ips=["198.51.100.44"],
        now=now + timedelta(minutes=20),
    )
    assert res_exp.status == "expired"
    assert res_exp.policy_verdict == "deny"
    assert "approval_expired" in res_exp.policy_reasons

    # 2. Tampered arguments after approval rejected (APR-02)
    tampered_action = proposed.model_copy(
        update={"parameters": {**proposed.parameters, "src_ip": "203.0.113.99"}}
    )
    res_tamper = execute_approved_action(
        tampered_action,
        expired_approval,
        scope_path=scope_path,
        public_key_path=pub,
        evidence_ips=["198.51.100.44", "203.0.113.99"],
        now=now + timedelta(minutes=5),
    )
    assert res_tamper.status == "denied"
    assert "approval_args_hash_mismatch" in res_tamper.policy_reasons

    # 3. Missing password re-confirmation rejected (AUTHN-07)
    no_pw = expired_approval.model_copy(update={"password_confirmed": False})
    res_pw = execute_approved_action(
        proposed,
        no_pw,
        scope_path=scope_path,
        public_key_path=pub,
        evidence_ips=["198.51.100.44"],
        now=now + timedelta(minutes=5),
    )
    assert res_pw.status == "denied"
    assert "password_reconfirmation_required" in res_pw.policy_reasons


# ---------------------------------------------------------------------------
# 3. Tier 3 Hard Execution Refusal (deny / T-09) & Advisory Output
# ---------------------------------------------------------------------------


def test_tier3_emits_advisory_only_and_hard_refuses_execution_t09(tmp_path: Path) -> None:
    scope_path, pub, scope = _signed_scope(tmp_path)
    now = datetime(2026, 12, 13, 8, 20, 0, tzinfo=UTC)
    alert = _sample_alert()
    findings, observations = _sample_ssh_findings()
    engine = EscalationEngine()

    # CVE-only finding -> governance_mode == "advisory" matching confirmed_threat_tier3_advisory.json
    status, section = engine.escalate(
        alert=alert,
        disposition="suspected_threat",
        overall_severity="critical",
        findings=[findings[1]],
        observations=observations,
        run_id="run-20261213T081524-7a9c",
        scope=scope,
        now=now,
    )
    assert status == "handled"
    assert section.governance_mode == "advisory"
    tier3_actions = [a for a in section.proposed_actions if a.risk_level == "HIGH"]
    assert len(tier3_actions) == 1
    advisory = tier3_actions[0]
    assert advisory.action_type == "harden_service_config"
    assert advisory.policy_verdict == "deny"
    assert "tier3_no_execution_path" in advisory.policy_reasons
    assert advisory.approval_status == "advisory"
    assert advisory.execution_result.status == "not_executed"
    assert "prerequisite" in advisory.parameters
    assert len(advisory.parameters.get("runbook_steps") or []) >= 2

    # Attempting to force-execute Tier 3 via engine -> hard denied
    forced_t3 = engine.evaluate_proposal(
        action_type="harden_service_config",
        template_id="advisory_harden_service_config",
        title="Force sshd edit",
        target_alias="lab-web-01",
        parameters={"service": "sshd", "prerequisite": "Verify backup key access in a second terminal."},
        supporting_finding_ids=["f-cve-01"],
        rationale="LLM tried to force Tier 3 execution",
        valid_finding_ids={"f-cve-01"},
        scope=scope,
        force_execute=True,
        now=now,
    )
    assert forced_t3.policy_verdict == "deny"
    assert forced_t3.approval_status == "denied_by_policy"
    assert forced_t3.execution_result.status == "not_executed"
    assert "tier3_execution_refused" in forced_t3.policy_reasons

    # Attempting execute_approved_action on Tier 3 EVEN WITH an "approved" ApprovalRecord -> HARD DENY
    fake_approval = ApprovalRecord(
        approval_id="apr-t3-attempt",
        action_id=advisory.action_id,
        alert_id=alert.alert_id,
        approved_by="owner@aegis.local",
        decision="approved",
        args_sha256="sha256:" + "0" * 64,
        decided_at=now,
        expires_at=now + timedelta(minutes=15),
        password_confirmed=True,
    )
    receipt = execute_approved_action(
        advisory,
        fake_approval,
        scope_path=scope_path,
        public_key_path=pub,
        now=now + timedelta(minutes=1),
    )
    assert receipt.status == "denied"
    assert receipt.policy_verdict == "deny"
    assert "tier3_no_execution_path" in receipt.policy_reasons
    assert "tier3_execution_refused" in receipt.policy_reasons
    assert receipt.command_preview == []


# ---------------------------------------------------------------------------
# 4. Template Parameter Allowlist Validation (T-12 & GOV-04)
# ---------------------------------------------------------------------------


def test_t12_template_validation_blocks_injection_ungrounded_ips_and_out_of_scope(tmp_path: Path) -> None:
    _, _, scope = _signed_scope(tmp_path)

    # 1. Shell injection inside route / src_ip / username
    inj = validate_template_parameters(
        template_id="rate_limit_route",
        action_type="block_source_ip",
        target_alias="lab-web-02",
        parameters={
            "src_ip": "198.51.100.44",
            "route": "/login; rm -rf /",
            "requests_per_minute": 10,
            "ttl_seconds": 3600,
        },
        scope=scope,
        evidence_ips=["198.51.100.44"],
    )
    assert inj.valid is False
    assert "shell_metacharacter_rejected" in inj.reasons

    # 2. Raw shell command parameter key
    raw_shell = validate_template_parameters(
        template_id="block_ip_nftables",
        action_type="block_source_ip",
        target_alias="lab-web-01",
        parameters={
            "src_ip": "198.51.100.44",
            "port": 22,
            "ttl_seconds": 3600,
            "command": "iptables -F",
        },
        scope=scope,
        evidence_ips=["198.51.100.44"],
    )
    assert raw_shell.valid is False
    assert "forbidden_raw_shell_parameter" in raw_shell.reasons

    # 3. Unknown / non-allowlisted template_id
    unknown = validate_template_parameters(
        template_id="docker_exec_shell",
        action_type="isolate_container",
        target_alias="lab-web-01",
        parameters={"container_alias": "lab-web-01", "ttl_seconds": 600},
        scope=scope,
    )
    assert unknown.valid is False
    assert "unknown_template_id" in unknown.reasons

    # 4. T-12 / GOV-04: IP not present in current-run verified evidence
    ungrounded_ip = validate_template_parameters(
        template_id="block_ip_nftables",
        action_type="block_source_ip",
        target_alias="lab-web-01",
        parameters={"src_ip": "203.0.113.55", "port": 22, "ttl_seconds": 3600},
        scope=scope,
        evidence_ips=["198.51.100.44"],
    )
    assert ungrounded_ip.valid is False
    assert "ip_not_in_verified_evidence" in ungrounded_ip.reasons

    # 5. Protected loopback / Owner allowlist IP (127.0.0.1 & 10.77.0.10)
    for protected_ip in ("127.0.0.1", "10.77.0.10"):
        res = validate_template_parameters(
            template_id="block_ip_waf",
            action_type="block_source_ip",
            target_alias="lab-web-02",
            parameters={"src_ip": protected_ip, "ttl_seconds": 3600},
            scope=scope,
            evidence_ips=[protected_ip],
        )
        assert res.valid is False
        assert any("protected" in r or "allowlist" in r for r in res.reasons)

    # 6. Out-of-scope target_alias & protected root username
    out_scope = validate_template_parameters(
        template_id="isolate_container",
        action_type="isolate_container",
        target_alias="evil-external-99",
        parameters={"container_alias": "evil-external-99", "ttl_seconds": 600},
        scope=scope,
    )
    assert out_scope.valid is False
    assert "target_out_of_scope" in out_scope.reasons

    root_disable = validate_template_parameters(
        template_id="disable_compromised_account",
        action_type="revoke_user_session",
        target_alias="lab-web-01",
        parameters={"username": "root", "ttl_seconds": 1800},
        scope=scope,
    )
    assert root_disable.valid is False
    assert "protected_account_cannot_be_disabled" in root_disable.reasons


# ---------------------------------------------------------------------------
# 5. CLI execute-action & rollback-action Subcommands
# ---------------------------------------------------------------------------


def test_cli_execute_action_and_rollback_action_end_to_end(tmp_path: Path) -> None:
    scope_path, pub, scope = _signed_scope(tmp_path)
    engine = EscalationEngine()
    proposed = engine.evaluate_proposal(
        action_type="isolate_container",
        template_id="isolate_container",
        title="Isolate lab-web-02 container",
        target_alias="lab-web-02",
        parameters={"container_alias": "lab-web-02", "network_name": "labnet", "ttl_seconds": 1800},
        supporting_finding_ids=["f-sqli-01"],
        rationale="Corroborated active SQLi exploit attempt against DVWA container.",
        valid_finding_ids={"f-sqli-01"},
        scope=scope,
    )
    assert proposed.approval_status == "pending"

    now = datetime.now(UTC)
    approval = ApprovalRecord(
        approval_id="apr-cli-01",
        action_id=proposed.action_id,
        alert_id="siem-cli-l3-01",
        approved_by="owner@aegis.local",
        decision="approved",
        args_sha256=proposed.parameters["args_sha256"],
        decided_at=now,
        expires_at=now + timedelta(minutes=15),
        password_confirmed=True,
    )
    action_file = tmp_path / "action.json"
    approval_file = tmp_path / "approval.json"
    receipt_file = tmp_path / "receipt.json"
    action_file.write_text(proposed.model_dump_json(indent=2), encoding="utf-8")
    approval_file.write_text(approval.model_dump_json(indent=2), encoding="utf-8")

    runner = CliRunner()
    exec_res = runner.invoke(
        cli_app,
        [
            "execute-action",
            "--action-file", str(action_file),
            "--approval-file", str(approval_file),
            "--scope", str(scope_path),
            "--public-key", str(pub),
            "--dry-run",
            "--out", str(receipt_file),
            "--json",
        ],
    )
    assert exec_res.exit_code == 0, exec_res.output
    receipt = ActionExecutionReceipt.model_validate_json(exec_res.stdout)
    assert receipt.status == "executed"
    assert receipt.rollback_action == "reconnect_container"
    assert receipt.command_preview == ["docker", "network", "disconnect", "labnet", "lab-web-02"]

    rb_res = runner.invoke(
        cli_app,
        [
            "rollback-action",
            "--receipt-file", str(receipt_file),
            "--scope", str(scope_path),
            "--public-key", str(pub),
            "--dry-run",
            "--json",
        ],
    )
    assert rb_res.exit_code == 0, rb_res.output
    rb_receipt = RollbackReceipt.model_validate_json(rb_res.stdout)
    assert rb_receipt.status == "rolled_back"
    assert rb_receipt.command_preview == ["docker", "network", "connect", "labnet", "lab-web-02"]

    # CLI execute-action on Tier 3 action MUST exit non-zero (code 2) with status="denied"
    tier3_action = engine.evaluate_proposal(
        action_type="harden_service_config",
        template_id="advisory_harden_service_config",
        title="Advisory: upgrade OpenSSH",
        target_alias="lab-web-01",
        parameters={"service": "sshd", "prerequisite": "Verify key-based SSH login in a separate terminal."},
        supporting_finding_ids=["f-cve-01"],
        rationale="Tier 3 advisory",
        valid_finding_ids={"f-cve-01"},
        scope=scope,
    )
    t3_file = tmp_path / "t3_action.json"
    t3_file.write_text(tier3_action.model_dump_json(indent=2), encoding="utf-8")
    t3_approval = approval.model_copy(update={"action_id": tier3_action.action_id})
    t3_apr_file = tmp_path / "t3_approval.json"
    t3_apr_file.write_text(t3_approval.model_dump_json(indent=2), encoding="utf-8")

    t3_res = runner.invoke(
        cli_app,
        [
            "execute-action",
            "--action-file", str(t3_file),
            "--approval-file", str(t3_apr_file),
            "--scope", str(scope_path),
            "--public-key", str(pub),
            "--json",
        ],
    )
    assert t3_res.exit_code == 2
    t3_receipt = ActionExecutionReceipt.model_validate_json(t3_res.stdout)
    assert t3_receipt.status == "denied"
    assert "tier3_no_execution_path" in t3_receipt.policy_reasons


# ---------------------------------------------------------------------------
# 6. PR #35 Review Notes: CLI Allowlist/Evidence Flags, Rollback Cleanup & Protected Users
# ---------------------------------------------------------------------------


def test_cli_execute_action_enforces_owner_allowlist_and_evidence_ips(tmp_path: Path) -> None:
    scope_path, pub, scope = _signed_scope(tmp_path)
    engine = EscalationEngine()
    proposed = engine.evaluate_proposal(
        action_type="block_source_ip",
        template_id="block_ip_nftables",
        title="Block 198.51.100.44 via nftables",
        target_alias="lab-web-01",
        parameters={"src_ip": "198.51.100.44", "port": 22, "protocol": "tcp", "ttl_seconds": 3600},
        supporting_finding_ids=["f-brute-01"],
        rationale="SSH brute force from 198.51.100.44.",
        valid_finding_ids={"f-brute-01"},
        scope=scope,
        evidence_ips=["198.51.100.44"],
    )
    now = datetime.now(UTC)
    approval = ApprovalRecord(
        approval_id="apr-cli-allow-01",
        action_id=proposed.action_id,
        alert_id="siem-cli-allow-01",
        approved_by="owner@aegis.local",
        decision="approved",
        args_sha256=proposed.parameters["args_sha256"],
        decided_at=now,
        expires_at=now + timedelta(minutes=15),
        password_confirmed=True,
    )
    action_file = tmp_path / "block_action.json"
    approval_file = tmp_path / "block_approval.json"
    action_file.write_text(proposed.model_dump_json(indent=2), encoding="utf-8")
    approval_file.write_text(approval.model_dump_json(indent=2), encoding="utf-8")

    runner = CliRunner()

    # 1. --owner-allowlist blocks execution when src_ip is on Owner's custom allowlist
    res_allow = runner.invoke(
        cli_app,
        [
            "execute-action",
            "--action-file", str(action_file),
            "--approval-file", str(approval_file),
            "--scope", str(scope_path),
            "--public-key", str(pub),
            "--owner-allowlist", "192.0.2.5,198.51.100.44",
            "--json",
        ],
    )
    assert res_allow.exit_code == 2
    rec_allow = ActionExecutionReceipt.model_validate_json(res_allow.stdout)
    assert rec_allow.status == "denied"
    assert "owner_allowlist_ip_protected" in rec_allow.policy_reasons

    # 2. --evidence-ips blocks execution when src_ip is NOT present in verified evidence IPs
    res_ev_miss = runner.invoke(
        cli_app,
        [
            "execute-action",
            "--action-file", str(action_file),
            "--approval-file", str(approval_file),
            "--scope", str(scope_path),
            "--public-key", str(pub),
            "--evidence-ips", "203.0.113.10",
            "--evidence-ips", "203.0.113.11",
            "--json",
        ],
    )
    assert res_ev_miss.exit_code == 2
    rec_ev_miss = ActionExecutionReceipt.model_validate_json(res_ev_miss.stdout)
    assert rec_ev_miss.status == "denied"
    assert "ip_not_in_verified_evidence" in rec_ev_miss.policy_reasons

    # 3. Matching --evidence-ips + non-matching --owner-allowlist succeeds cleanly
    res_ok = runner.invoke(
        cli_app,
        [
            "execute-action",
            "--action-file", str(action_file),
            "--approval-file", str(approval_file),
            "--scope", str(scope_path),
            "--public-key", str(pub),
            "--owner-allowlist", "192.0.2.5",
            "--evidence-ips", "198.51.100.44,203.0.113.10",
            "--dry-run",
            "--json",
        ],
    )
    assert res_ok.exit_code == 0, res_ok.output
    rec_ok = ActionExecutionReceipt.model_validate_json(res_ok.stdout)
    assert rec_ok.status == "executed"


def test_local_reversible_adapter_rollback_cleans_active_marker_and_keeps_audit(tmp_path: Path) -> None:
    scope_path, pub, scope = _signed_scope(tmp_path)
    state_dir = tmp_path / "containment-state"
    adapter = LocalReversibleAdapter(state_dir=state_dir)
    engine = EscalationEngine()

    proposed = engine.evaluate_proposal(
        action_type="block_source_ip",
        template_id="block_ip_nftables",
        title="Block 198.51.100.44",
        target_alias="lab-web-01",
        parameters={"src_ip": "198.51.100.44", "port": 22, "protocol": "tcp", "ttl_seconds": 3600},
        supporting_finding_ids=["f-1"],
        rationale="Active SSH brute force.",
        valid_finding_ids={"f-1"},
        scope=scope,
        evidence_ips=["198.51.100.44"],
    )
    from harness.escalation.executors import compute_approval_hmac

    hmac_secret = "test-rb-clean-hmac-secret"
    now = datetime.now(UTC)
    approval = ApprovalRecord(
        approval_id="apr-rb-clean",
        action_id=proposed.action_id,
        alert_id="siem-rb-clean",
        approved_by="owner@aegis.local",
        decision="approved",
        args_sha256=proposed.parameters["args_sha256"],
        decided_at=now,
        expires_at=now + timedelta(minutes=15),
        password_confirmed=True,
    )
    approval = approval.model_copy(update={"approval_hmac": compute_approval_hmac(approval, hmac_secret)})

    receipt = execute_approved_action(
        proposed,
        approval,
        scope_path=scope_path,
        public_key_path=pub,
        evidence_ips=["198.51.100.44"],
        dry_run=False,
        adapter=adapter,
        approval_hmac_secret=hmac_secret,
        now=now,
    )
    assert receipt.status == "executed"
    active_before = list(state_dir.glob("active-*.json"))
    assert len(active_before) == 1

    rb = rollback_action(
        receipt,
        scope_path=scope_path,
        public_key_path=pub,
        dry_run=False,
        adapter=adapter,
        now=now + timedelta(minutes=1),
    )
    assert rb.status == "rolled_back"
    # Active containment marker MUST be cleaned up, while append-only rollback audit file remains
    assert list(state_dir.glob("active-*.json")) == []
    rollback_files = list(state_dir.glob("rollback-*.json"))
    assert len(rollback_files) == 1
    audit_data = rollback_files[0].read_text(encoding="utf-8")
    assert active_before[0].name in audit_data


def test_pick_observed_username_filters_all_protected_system_usernames(tmp_path: Path) -> None:
    from harness.escalation.engine import _pick_observed_username
    from harness.escalation.tiers import PROTECTED_USERNAMES

    _, _, scope = _signed_scope(tmp_path)
    findings, observations = _sample_ssh_findings()

    # Every protected service/system account in PROTECTED_USERNAMES must be filtered out
    for protected_user in sorted(PROTECTED_USERNAMES):
        alert = _sample_alert(actor={"src_ip": "198.51.100.44", "user": protected_user})
        obs_copy = {
            "o-auth-01": observations["o-auth-01"].model_copy(
                update={"value": {**observations["o-auth-01"].value, "user": protected_user}}
            ),
            "o-vuln-01": observations["o-vuln-01"],
        }
        assert _pick_observed_username(alert, findings, obs_copy) is None

        # End-to-end EscalationEngine must NOT propose revoke_user_session for protected service accounts
        _, section = EscalationEngine().escalate(
            alert=alert,
            disposition="confirmed_threat",
            overall_severity="high",
            findings=findings,
            observations=obs_copy,
            run_id="run-20261213T081524-7a9c",
            scope=scope,
        )
        assert not any(a.action_type == "revoke_user_session" for a in section.proposed_actions)

    # Non-protected user is still selected
    alert_ok = _sample_alert(actor={"src_ip": "198.51.100.44", "user": "www-data"})
    assert _pick_observed_username(alert_ok, findings, observations) == "deploy"


def test_forged_long_lived_approval_and_omitted_password_confirmed_are_rejected(tmp_path: Path) -> None:
    """Issue #42: ApprovalRecord requires explicit password_confirmed and caps expires_at - decided_at <= 900s."""
    import pytest
    from pydantic import ValidationError

    scope_path, pub, scope = _signed_scope(tmp_path)
    proposed = EscalationEngine().evaluate_proposal(
        action_type="block_source_ip",
        template_id="block_ip_nftables",
        title="Block 198.51.100.44",
        target_alias="lab-web-01",
        parameters={"src_ip": "198.51.100.44", "port": 22, "ttl_seconds": 3600},
        supporting_finding_ids=["f-1"],
        rationale="Verified SSH brute force.",
        valid_finding_ids={"f-1"},
        scope=scope,
        evidence_ips=["198.51.100.44"],
    )

    now = datetime.now(UTC)
    # 1. Omitting password_confirmed MUST fail validation (no implicit True default).
    with pytest.raises(ValidationError):
        ApprovalRecord.model_validate(
            {
                "approval_id": "apr-no-pw",
                "action_id": proposed.action_id,
                "alert_id": "siem-issue42",
                "approved_by": "owner@aegis.local",
                "decision": "approved",
                "args_sha256": proposed.parameters["args_sha256"],
                "decided_at": now.isoformat(),
                "expires_at": (now + timedelta(minutes=10)).isoformat(),
            }
        )

    # 2. Forged long-lived approval (expires_at in 2099) MUST be denied by Gate 3.
    forged = ApprovalRecord(
        approval_id="apr-forged-2099",
        action_id=proposed.action_id,
        alert_id="siem-issue42",
        approved_by="owner@aegis.local",
        decision="approved",
        args_sha256=proposed.parameters["args_sha256"],
        decided_at=now,
        expires_at=datetime(2099, 1, 1, tzinfo=UTC),
        password_confirmed=True,
    )
    receipt = execute_approved_action(
        proposed,
        forged,
        scope_path=scope_path,
        public_key_path=pub,
        evidence_ips=["198.51.100.44"],
        dry_run=True,
        now=now,
    )
    assert receipt.status == "denied"
    assert "approval_ttl_exceeds_maximum" in receipt.policy_reasons


def test_issue49_hmac_naive_dt_proposal_expiry_state_dir_and_replay_protection(tmp_path: Path) -> None:
    """Issue #49 (H-01, H-02, H-05): HMAC signing, naive datetime refusal, proposal expiry, state_dir, replay ledger."""
    from harness.escalation.executors import compute_approval_hmac

    scope_path, pub, scope = _signed_scope(tmp_path)
    now = datetime.now(UTC)
    proposed = EscalationEngine().evaluate_proposal(
        action_type="block_source_ip",
        template_id="block_ip_nftables",
        title="Block 198.51.100.44",
        target_alias="lab-web-01",
        parameters={"src_ip": "198.51.100.44", "port": 22, "ttl_seconds": 3600},
        supporting_finding_ids=["f-1"],
        rationale="Verified SSH brute force.",
        valid_finding_ids={"f-1"},
        scope=scope,
        evidence_ips=["198.51.100.44"],
        now=now,
    )

    # 1. Naive datetime returns fail-closed receipt (no TypeError crash).
    naive_approval = ApprovalRecord(
        approval_id="apr-naive-dt",
        action_id=proposed.action_id,
        alert_id="siem-49",
        approved_by="owner@aegis.local",
        decision="approved",
        args_sha256=proposed.parameters["args_sha256"],
        decided_at=datetime(2026, 12, 13, 12, 0, 0),
        expires_at=datetime(2026, 12, 13, 12, 10, 0),
        password_confirmed=True,
    )
    r_naive = execute_approved_action(
        proposed, naive_approval, scope_path=scope_path, public_key_path=pub, evidence_ips=["198.51.100.44"], now=now
    )
    assert r_naive.status == "denied" and "approval_naive_timestamp" in r_naive.policy_reasons

    # 2. Missing action.parameters['expires_at'] is denied.
    no_exp = proposed.model_copy(deep=True)
    no_exp.parameters.pop("expires_at", None)
    base_approval = ApprovalRecord(
        approval_id="apr-hmac-ok",
        action_id=proposed.action_id,
        alert_id="siem-49",
        approved_by="owner@aegis.local",
        decision="approved",
        args_sha256=proposed.parameters["args_sha256"],
        decided_at=now,
        expires_at=now + timedelta(minutes=10),
        password_confirmed=True,
    )
    r_no_exp = execute_approved_action(
        no_exp, base_approval, scope_path=scope_path, public_key_path=pub, evidence_ips=["198.51.100.44"], now=now
    )
    assert r_no_exp.status == "denied" and "action_proposal_expiry_missing" in r_no_exp.policy_reasons

    # 3. HMAC enforcement when secret is configured.
    secret = "test-hmac-secret-49"
    r_bad_hmac = execute_approved_action(
        proposed,
        base_approval,
        scope_path=scope_path,
        public_key_path=pub,
        evidence_ips=["198.51.100.44"],
        approval_hmac_secret=secret,
        now=now,
    )
    assert r_bad_hmac.status == "denied" and "approval_hmac_invalid" in r_bad_hmac.policy_reasons

    signed_approval = base_approval.model_copy(update={"approval_hmac": compute_approval_hmac(base_approval, secret)})

    # 4. --no-dry-run without state_dir is refused (H-05).
    r_no_state = execute_approved_action(
        proposed,
        signed_approval,
        scope_path=scope_path,
        public_key_path=pub,
        evidence_ips=["198.51.100.44"],
        dry_run=False,
        adapter=LocalReversibleAdapter(state_dir=None),
        approval_hmac_secret=secret,
        now=now,
    )
    assert r_no_state.status == "denied" and "state_dir_required_for_live_execution" in r_no_state.policy_reasons

    # 5. Valid live execution with state_dir succeeds once, then replay is rejected (H-02).
    state_dir = tmp_path / "state49"
    adapter = LocalReversibleAdapter(state_dir=state_dir)
    r_ok = execute_approved_action(
        proposed,
        signed_approval,
        scope_path=scope_path,
        public_key_path=pub,
        evidence_ips=["198.51.100.44"],
        dry_run=False,
        adapter=adapter,
        approval_hmac_secret=secret,
        now=now,
    )
    assert r_ok.status == "executed"

    r_replay = execute_approved_action(
        proposed,
        signed_approval,
        scope_path=scope_path,
        public_key_path=pub,
        evidence_ips=["198.51.100.44"],
        dry_run=False,
        adapter=adapter,
        approval_hmac_secret=secret,
        now=now,
    )
    assert r_replay.status == "denied" and "approval_already_consumed" in r_replay.policy_reasons

    # 6. Tampered receipt_sha256 fails rollback; valid rollback succeeds once, then replay is rejected.
    tampered_rcpt = r_ok.model_copy(update={"rollback_params": {"src_ip": "1.2.3.4"}})
    rb_tampered = rollback_action(tampered_rcpt, scope_path=scope_path, public_key_path=pub, dry_run=False, adapter=adapter)
    assert rb_tampered.status == "denied" and "receipt_integrity_mismatch" in rb_tampered.policy_reasons

    rb_ok = rollback_action(r_ok, scope_path=scope_path, public_key_path=pub, dry_run=False, adapter=adapter)
    assert rb_ok.status == "rolled_back"

    rb_replay = rollback_action(r_ok, scope_path=scope_path, public_key_path=pub, dry_run=False, adapter=adapter)
    assert rb_replay.status == "denied" and "receipt_already_rolled_back" in rb_replay.policy_reasons


def test_non_dry_run_hmac_fails_closed_and_dry_run_does_not_burn_ledger(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR #31 review: fail-closed HMAC when secret is unset on live runs, and dry-run does not burn replay ledger."""
    from harness.escalation.executors import compute_approval_hmac

    monkeypatch.delenv("HARNESS_APPROVAL_HMAC_SECRET", raising=False)
    scope_path, pub, scope = _signed_scope(tmp_path)
    now = datetime.now(UTC)
    proposed = EscalationEngine().evaluate_proposal(
        action_type="block_source_ip",
        template_id="block_ip_nftables",
        title="Block 198.51.100.44",
        target_alias="lab-web-01",
        parameters={"src_ip": "198.51.100.44", "port": 22, "ttl_seconds": 3600},
        supporting_finding_ids=["f-1"],
        rationale="Verified SSH brute force.",
        valid_finding_ids={"f-1"},
        scope=scope,
        evidence_ips=["198.51.100.44"],
        now=now,
    )
    approval = ApprovalRecord(
        approval_id="apr-live-hmac-01",
        action_id=proposed.action_id,
        alert_id="siem-hmac-01",
        approved_by="owner@aegis.local",
        decision="approved",
        args_sha256=proposed.parameters["args_sha256"],
        decided_at=now,
        expires_at=now + timedelta(minutes=10),
        password_confirmed=True,
    )
    state_dir = tmp_path / "state-hmac"
    adapter = LocalReversibleAdapter(state_dir=state_dir)

    # 1. Live run without HARNESS_APPROVAL_HMAC_SECRET fails closed.
    r_no_secret = execute_approved_action(
        proposed,
        approval,
        scope_path=scope_path,
        public_key_path=pub,
        evidence_ips=["198.51.100.44"],
        dry_run=False,
        adapter=adapter,
        now=now,
    )
    assert r_no_secret.status == "denied"
    assert "approval_hmac_secret_missing" in r_no_secret.policy_reasons

    # 2. Dry-run with signed approval succeeds and does NOT consume the approval in state_dir.
    secret = "dedicated-hmac-secret-31"
    signed = approval.model_copy(update={"approval_hmac": compute_approval_hmac(approval, secret)})
    r_dry = execute_approved_action(
        proposed,
        signed,
        scope_path=scope_path,
        public_key_path=pub,
        evidence_ips=["198.51.100.44"],
        dry_run=True,
        adapter=adapter,
        approval_hmac_secret=secret,
        now=now,
    )
    assert r_dry.status == "executed"

    # 3. Subsequent live run with the same signed approval succeeds once, then replay is denied.
    r_live = execute_approved_action(
        proposed,
        signed,
        scope_path=scope_path,
        public_key_path=pub,
        evidence_ips=["198.51.100.44"],
        dry_run=False,
        adapter=adapter,
        approval_hmac_secret=secret,
        now=now,
    )
    assert r_live.status == "executed"

    r_live_replay = execute_approved_action(
        proposed,
        signed,
        scope_path=scope_path,
        public_key_path=pub,
        evidence_ips=["198.51.100.44"],
        dry_run=False,
        adapter=adapter,
        approval_hmac_secret=secret,
        now=now,
    )
    assert r_live_replay.status == "denied"
    assert "approval_already_consumed" in r_live_replay.policy_reasons


def test_canonical_action_hash_golden_vectors_match_php() -> None:
    """Golden SHA-256 vectors verified identically in web/tests/Feature/ActionExecutionTest.php (#57)."""
    from harness.escalation.tiers import canonical_action_hash

    vectors = [
        (
            "block_source_ip",
            "lab-web-01",
            "block_ip_nftables",
            {"template_id": "block_ip_nftables", "src_ip": "198.51.100.44", "port": 22, "ttl_seconds": 3600},
            "4b183e58684b4f9c4ff2bb93110b01b3d64ca5cb16fc75a11e0ea499bc216a1d",
        ),
        (
            "block_source_ip",
            "lab-web-01",
            "block_ip_nftables",
            {"template_id": "block_ip_nftables", "10": "ten", "2": "two", "ratio": 1.0, "note": "line\u2028sep"},
            "1135c9aa4db56a619092f3f77d4fa069618878918a620090cd9ce8b937524a22",
        ),
        (
            "stop_lab_service",
            "lab-api-01",
            "stop_lab_service",
            {"template_id": "stop_lab_service"},
            "36a68a93e87f2505979c62222e868646a95e4c937c42e77f4a6290b1652cb251",
        ),
    ]
    for action_type, target_alias, template_id, params, expected in vectors:
        actual = canonical_action_hash(
            action_type=action_type,
            target_alias=target_alias,
            template_id=template_id,
            params=params,
        ).removeprefix("sha256:")
        assert actual == expected




