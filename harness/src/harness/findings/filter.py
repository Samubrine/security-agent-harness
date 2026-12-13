"""Stage C — Evidence-backed alert disposition filter, D31 non-auto-close ceiling,
and end-to-end Layer 2 ``investigate_alert`` orchestrator (Issue #11).

Guarantees enforced in code:
* Every finding emitted into ``InvestigationResultV1`` passes ``validate_all()`` against
  the run's ``ArtifactStore`` (SHA-256 byte-span recomputation + ``native:cve_matcher``
  provenance). Zero unbacked claims or hallucinated CVEs can pass.
* **D31 / §8 Ceiling (T-11):** ``low`` and ``medium`` uncorroborated alerts close as
  ``filtered_noise`` with a recorded reason; ``high`` and ``critical`` alerts NEVER
  auto-close and remain open as ``awaiting_review`` for Owner inspection.
* Governance-compliant action handoff (D30 / GOV-01..06): Tier 0 auto-executes, Tier 2
  pauses in ``awaiting_user_approval`` (excluding loopback/Owner allowlist IPs and
  requiring evidence-observed IPs), and Tier 3 stays ``deny`` / ``advisory`` only.
"""

from __future__ import annotations

import ipaddress
import re
import time
from pathlib import Path
from typing import Any

from harness.analysers.cve_match import default_web_snapshot_path
from harness.artifacts import ArtifactStore
from harness.errors import HarnessError, ScopeError
from harness.escalation.models import (
    ActionExecutionResult,
    AlertSummary,
    CrossCheckSource,
    CrossCheckView,
    Disposition,
    EscalationSection,
    EvidenceGapView,
    InvestigationClaimView,
    InvestigationEvidenceRef,
    InvestigationFindingView,
    InvestigationIntegrity,
    InvestigationResultV1,
    InvestigationSection,
    InvestigationStats,
    OverallSeverity,
    PipelineStatus,
    ProposedAction,
    SiemAlertPayload,
)
from harness.escalation.engine import EscalationEngine
from harness.escalation.router import AlertTriageQueue, RouteDecision, route_alert
from harness.findings.validate import validate_all
from harness.models import Finding, Observation, ScopeFile
from harness.policy.scope import load_scope
from harness.runtime.replay import Replayer
from harness.runtime.runner import RunRequest, execute_run
from harness.util import clamp_text, new_id, read_json, read_jsonl, strip_control_chars, utcnow

_BLOCKING_GAP_KINDS = frozenset(
    {
        "provider_failure",
        "unreachable",
        "permission_denied",
        "tool_timeout",
        "budget_exhausted",
        "rejected_by_user",
        "no_cpe",
    }
)
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}
_HIGH_CEILING_SEVERITIES = frozenset({"high", "critical"})
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_RUN_RE = re.compile(r"\brun-[A-Za-z0-9T-]{4,64}\b")
_OWNER_ALLOWLIST_IPS = frozenset({"127.0.0.1", "::1", "10.77.0.10"})


def _alert_summary(alert: SiemAlertPayload) -> AlertSummary:
    return AlertSummary(
        siem_source=alert.siem_source,
        rule_id=alert.rule.id,
        rule_name=alert.rule.name,
        siem_severity=alert.rule.severity,
        host_alias=alert.target.host_alias,
        src_ip=alert.actor.src_ip if alert.actor else None,
        log_file=alert.evidence_context.log_file,
    )


def out_of_scope_result(alert: SiemAlertPayload, reason: str) -> InvestigationResultV1:
    """Fail-closed result when target or log alias is outside the Ed25519 signed scope."""
    return InvestigationResultV1(
        alert_id=alert.alert_id,
        detected_at=alert.detected_at,
        processed_at=utcnow(),
        pipeline_status="out_of_scope",
        alert_summary=_alert_summary(alert),
        investigation=None,
        escalation=EscalationSection(
            triggered=False,
            governance_mode="not_triggered",
            priority=None,
            summary=clamp_text(f"Refused before tool execution: {reason}", 1000),
            decision_source=None,
            model_id=None,
            proposed_actions=[],
        ),
        error=None,
    )


def failed_result_v1(alert: SiemAlertPayload, error: str) -> InvestigationResultV1:
    """Sanitized failure result when the pipeline encounters an unrecoverable error."""
    return InvestigationResultV1(
        alert_id=alert.alert_id,
        detected_at=alert.detected_at,
        processed_at=utcnow(),
        pipeline_status="failed",
        alert_summary=_alert_summary(alert),
        investigation=None,
        escalation=None,
        error=clamp_text(strip_control_chars(error), 600),
    )


def _overall_severity(findings: list[Finding]) -> OverallSeverity:
    if not findings:
        return "none"
    best = min(findings, key=lambda f: _SEVERITY_RANK.get(f.severity, 9))
    sev = best.severity
    if sev in {"critical", "high", "medium", "low", "info"}:
        return sev  # type: ignore[return-value]
    return "info"


def _excerpt_from_store(store: ArtifactStore, digest: str, start: int, end: int) -> str | None:
    try:
        raw = store.get(digest)
        chunk = raw[start:end].decode("utf-8", errors="replace").strip()
        cleaned = " ".join(strip_control_chars(chunk).split())
        return clamp_text(cleaned, 440)[:500] if cleaned else None
    except Exception:  # noqa: BLE001
        return None


def _build_finding_views(
    findings: list[Finding],
    observations: dict[str, Observation],
    store: ArtifactStore,
    alert_event_ids: set[str] | None = None,
) -> list[InvestigationFindingView]:
    views: list[InvestigationFindingView] = []
    expected_ids = alert_event_ids or set()
    for f in sorted(findings, key=lambda item: (_SEVERITY_RANK.get(item.severity, 9), item.id)):
        status = "confirmed" if f.status == "confirmed" else "possible"
        claims_out: list[InvestigationClaimView] = []
        refs_out: list[InvestigationEvidenceRef] = []
        seen_refs: set[tuple[str, int, int]] = set()
        cited_event_ids: list[str] = []
        cited_raw_hashes: list[str] = []

        for claim in f.claims:
            supports = list(claim.supports)
            if not supports:
                continue
            claims_out.append(
                InvestigationClaimView(
                    id=claim.id,
                    statement=claim.statement,
                    assertion=claim.assertion,
                    confidence=claim.confidence,
                    supports=supports,
                    caveats=list(claim.caveats),
                )
            )
            for obs_id in supports:
                obs = observations.get(obs_id)
                if obs is None:
                    continue
                if isinstance(obs.value, dict):
                    for eid in obs.value.get("event_ids") or ([obs.value["event_id"]] if obs.value.get("event_id") else []):
                        eid_str = str(eid)
                        if eid_str and eid_str not in cited_event_ids:
                            cited_event_ids.append(eid_str)
                    for rh in obs.value.get("raw_hashes") or ([obs.value["raw_sha256"]] if obs.value.get("raw_sha256") else []):
                        rh_str = str(rh)
                        if rh_str and rh_str not in cited_raw_hashes:
                            cited_raw_hashes.append(rh_str)
                for ref in obs.evidence:
                    key = (ref.artifact, ref.byte_start, ref.byte_end)
                    if key in seen_refs:
                        continue
                    seen_refs.add(key)
                    refs_out.append(
                        InvestigationEvidenceRef(
                            artifact_sha256=ref.artifact,
                            provider=obs.provider,
                            media_type=ref.media_type,
                            byte_start=ref.byte_start,
                            byte_end=ref.byte_end,
                            excerpt=_excerpt_from_store(store, ref.artifact, ref.byte_start, ref.byte_end),
                        )
                    )

        if not claims_out or not refs_out:
            continue

        narrative = f.narrative or ""
        if cited_event_ids or cited_raw_hashes:
            matched_alert_ids = [eid for eid in cited_event_ids if eid in expected_ids]
            id_list = matched_alert_ids or cited_event_ids
            parts: list[str] = []
            if id_list:
                parts.append(f"event.id={', '.join(id_list[:10])}")
            if cited_raw_hashes:
                parts.append(f"aegis.raw_sha256={', '.join(cited_raw_hashes[:10])}")
            citation = f"Corroborated Layer 1 events ({'; '.join(parts)})."
            narrative = f"{narrative} {citation}".strip() if narrative else citation

        views.append(
            InvestigationFindingView(
                id=f.id,
                title=f.title,
                severity=f.severity,
                status=status,  # type: ignore[arg-type]
                cves=list(f.cve),
                cpes=list(f.cpe),
                narrative=narrative or None,
                claims=claims_out,
                evidence_refs=refs_out,
            )
        )
    return views


def _build_cross_checks(
    correlations: list[dict[str, Any]],
    observations: dict[str, Observation],
) -> list[CrossCheckView]:
    out: list[CrossCheckView] = []
    for corr in correlations:
        rel_raw = str(corr.get("relation") or "")
        relation = "conflict" if rel_raw == "conflict" else ("agreement" if rel_raw == "agreement" else "corroboration")
        sources: list[CrossCheckSource] = []
        for obs_id in corr.get("observation_ids") or []:
            obs = observations.get(str(obs_id))
            if obs is None:
                continue
            version = obs.value.get("version") if isinstance(obs.value, dict) else None
            sources.append(CrossCheckSource(provider=obs.provider, version=str(version) if version else None))
        out.append(
            CrossCheckView(
                subject=str(corr.get("key") or "unknown"),
                relation=relation,  # type: ignore[arg-type]
                sources=sources,
            )
        )
    return out


def _classify_disposition(
    validated_findings: list[Finding],
    gaps: list[dict[str, Any]],
    run_status: str,
) -> Disposition:
    if any(f.status == "confirmed" for f in validated_findings):
        return "confirmed_threat"
    if validated_findings:
        return "suspected_threat"
    blocking = [g for g in gaps if str(g.get("kind") or "") in _BLOCKING_GAP_KINDS]
    if run_status == "completed" and not blocking:
        return "false_positive"
    return "inconclusive"


def _check_summary_grounding(summary: str, validated_findings: list[Finding], run_id: str) -> bool:
    known_cves = {c.upper() for f in validated_findings for c in f.cve}
    for hit in _CVE_RE.findall(summary):
        if hit.upper() not in known_cves:
            return False
    for hit in _RUN_RE.findall(summary):
        if hit != run_id:
            return False
    return True


def _verified_attacker_ip(
    alert: SiemAlertPayload,
    findings: list[Finding],
    observations: dict[str, Observation],
) -> str | None:
    """Return an attacker IP ONLY if it appears in verified current-run evidence (GOV-04)
    and is not loopback or on the Owner allowlist."""
    candidate_ips: list[str] = []
    for f in findings:
        for claim in f.claims:
            for obs_id in claim.supports:
                obs = observations.get(obs_id)
                if obs is None or not isinstance(obs.value, dict):
                    continue
                for field in ("top_source", "top_auth_source", "src_ip"):
                    val = obs.value.get(field)
                    if isinstance(val, str) and val.strip():
                        candidate_ips.append(val.strip())

    # Prefer the alert's actor src_ip if corroborated by current-run evidence.
    alert_ip = alert.actor.src_ip.strip() if alert.actor and alert.actor.src_ip else None
    ordered = ([alert_ip] if alert_ip and alert_ip in candidate_ips else []) + candidate_ips
    for ip_str in ordered:
        if ip_str in _OWNER_ALLOWLIST_IPS:
            continue
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
            continue
        return ip_str
    return None


def _build_escalation_for_threat(
    alert: SiemAlertPayload,
    disposition: Disposition,
    overall_severity: OverallSeverity,
    findings: list[Finding],
    observations: dict[str, Observation],
    run_id: str,
) -> tuple[PipelineStatus, EscalationSection]:
    """Build governance-compliant Layer 3 handoff actions grounded in validated findings (D30)."""
    now = utcnow()
    finding_ids = [f.id for f in findings]
    all_cves = sorted({c for f in findings for c in f.cve})
    priority: Any = (
        overall_severity
        if overall_severity in {"critical", "high", "medium", "low"}
        else (alert.rule.severity if alert.rule.severity in {"critical", "high", "medium", "low"} else "medium")
    )
    actions: list[ProposedAction] = []

    # Tier 0 (LOW) internal incident record — always allowed and auto-executed.
    actions.append(
        ProposedAction(
            action_id=f"act-inc-{new_id('', 4)[1:]}",
            action_type="create_incident_record",
            title=clamp_text(f"Record verified {disposition.replace('_', ' ')} on {alert.target.host_alias}", 200),
            target_alias=alert.target.host_alias,
            parameters={"severity": priority, "run_id": run_id, "cve_ids": all_cves},
            supporting_finding_ids=finding_ids,
            rationale="Persist verified Layer 2 findings and SHA-256 artifact digests into the AEGIS incident ledger.",
            risk_level="LOW",
            policy_verdict="allow",
            policy_reasons=["risk_low"],
            approval_status="auto_approved",
            execution_result=ActionExecutionResult(
                status="executed",
                executed_at=now,
                output_summary=f"Incident record linked to {run_id} with {len(finding_ids)} validated finding(s).",
            ),
        )
    )

    # Tier 2 (MEDIUM) reversible containment: temporary IP block behind explicit Owner approval (GOV-04).
    attacker_ip = _verified_attacker_ip(alert, findings, observations)
    has_active_attack = any(
        any(
            c.rule_id in {"auth_bruteforce", "http_auth_burst", "http_sqli_probe", "http_cmd_injection_probe", "http_xss_probe"}
            for c in f.claims
        )
        for f in findings
    )
    if attacker_ip and has_active_attack:
        actions.append(
            ProposedAction(
                action_id=f"act-blk-{new_id('', 4)[1:]}",
                action_type="block_source_ip",
                title=f"Temporarily block source IP {attacker_ip} on {alert.target.host_alias}",
                target_alias=alert.target.host_alias,
                parameters={
                    "src_ip": attacker_ip,
                    "port": alert.target.port_hint or 22,
                    "duration_minutes": 60,
                },
                supporting_finding_ids=finding_ids,
                rationale=(
                    f"Source IP {attacker_ip} is corroborated in current-run artifacts; a temporary "
                    "60-minute auto-rollback block halts ongoing probing pending Owner approval."
                ),
                risk_level="MEDIUM",
                policy_verdict="ask",
                policy_reasons=["tier2_reversible_ask", "tainted_arguments_t3"],
                approval_status="pending",
                execution_result=ActionExecutionResult(
                    status="not_executed",
                    executed_at=None,
                    output_summary="Paused by PolicyEngine: Tier 2 reversible containment requires explicit Owner approval.",
                ),
            )
        )

    # Tier 3 (HIGH) advisory-only recommendation for matched CVEs (GOV-01, GOV-06 — zero execution path).
    if all_cves:
        cve_finding_ids = [f.id for f in findings if f.cve] or finding_ids
        actions.append(
            ProposedAction(
                action_id=f"act-adv-{new_id('', 4)[1:]}",
                action_type="harden_service_config",
                title=clamp_text(f"Advisory: patch/harden service matching {', '.join(all_cves[:3])} on {alert.target.host_alias}", 200),
                target_alias=alert.target.host_alias,
                parameters={
                    "service": alert.target.service_hint or "exposed_service",
                    "cve_ids": all_cves,
                    "prerequisite": "Verify backup administrative access (e.g., key-based login in a separate session) before restarting services.",
                },
                supporting_finding_ids=cve_finding_ids,
                rationale=(
                    "Tier 3 host-wide upgrades and service configuration changes have no system execution "
                    "path (GOV-01); delivered strictly as an Owner advisory with lockout prerequisite (GOV-06)."
                ),
                risk_level="HIGH",
                policy_verdict="deny",
                policy_reasons=["tier3_no_execution_path"],
                approval_status="advisory",
                execution_result=ActionExecutionResult(
                    status="not_executed",
                    executed_at=None,
                    output_summary="Advisory only (Tier 3): Owner must verify prerequisite and apply manually.",
                ),
            )
        )

    has_pending = any(a.approval_status == "pending" for a in actions)
    has_advisory = any(a.approval_status == "advisory" for a in actions)
    if has_pending:
        return (
            "awaiting_approval",
            EscalationSection(
                triggered=True,
                governance_mode="awaiting_user_approval",
                priority=priority,
                summary=(
                    f"Layer 3 logged the incident ({run_id}) and paused Tier 2 containment action(s) "
                    "awaiting explicit Owner approval under AI Governance policy."
                ),
                decision_source="deterministic_policy",
                model_id=None,
                proposed_actions=actions,
            ),
        )
    if has_advisory:
        return (
            "handled",
            EscalationSection(
                triggered=True,
                governance_mode="advisory",
                priority=priority,
                summary=(
                    f"Layer 3 recorded the incident ({run_id}) and emitted Tier 3 advisory guidance "
                    "(no execution path for host-wide OS changes)."
                ),
                decision_source="deterministic_policy",
                model_id=None,
                proposed_actions=actions,
            ),
        )
    return (
        "handled",
        EscalationSection(
            triggered=True,
            governance_mode="auto_executed",
            priority=priority,
            summary=f"Layer 3 automatically handled verified threat via LOW-risk Tier 0 action(s) ({run_id}).",
            decision_source="deterministic_policy",
            model_id=None,
            proposed_actions=actions,
        ),
    )


def filter_alert_run(
    *,
    alert: SiemAlertPayload,
    route: RouteDecision,
    run_dir: Path,
    provider_mode: str,
    planner: str,
    planner_fallback_reason: str | None = None,
    duration_ms: int | None = None,
    scope: ScopeFile | None = None,
) -> InvestigationResultV1:
    """Stage C: Validate findings against SHA-256 artifacts, classify disposition, and enforce D31."""
    run_dir = Path(run_dir)
    run_meta = read_json(run_dir / "run.json") if (run_dir / "run.json").exists() else {}
    run_id = str(run_meta.get("run_id") or run_dir.name)
    run_status = str(run_meta.get("status") or "failed")
    if run_status not in {"completed", "failed", "budget_exhausted", "denied"}:
        run_status = "failed"

    obs_raw = read_json(run_dir / "observations.json") if (run_dir / "observations.json").exists() else []
    findings_raw = read_json(run_dir / "findings.json") if (run_dir / "findings.json").exists() else []
    gaps_raw = read_jsonl(run_dir / "gaps.jsonl")
    correlations_raw = read_jsonl(run_dir / "correlations.jsonl")

    observations: dict[str, Observation] = {}
    for row in obs_raw if isinstance(obs_raw, list) else []:
        try:
            obs = Observation.model_validate(row)
            observations[obs.id] = obs
        except Exception:  # noqa: BLE001
            continue

    parsed_findings: list[Finding] = []
    for row in findings_raw if isinstance(findings_raw, list) else []:
        try:
            parsed_findings.append(Finding.model_validate(row))
        except Exception:  # noqa: BLE001
            continue

    store = ArtifactStore(run_dir, run_id)
    accepted, rejected = validate_all(parsed_findings, observations=observations, store=store)

    replayer = Replayer(run_dir)
    chain_verified = replayer.verify()

    alert_meta_event_ids = {
        str(eid)
        for eid in (alert.metadata.get("event_ids") or [])
        if isinstance(eid, (str, int)) and str(eid).strip()
    }
    finding_views = _build_finding_views(accepted, observations, store, alert_event_ids=alert_meta_event_ids)
    disposition = _classify_disposition(accepted, gaps_raw, run_status)
    overall_severity = _overall_severity(accepted)

    if disposition == "confirmed_threat":
        titles = "; ".join(f.title for f in accepted[:3])
        exec_summary = clamp_text(
            f"Layer 2 confirmed threat activity for {alert.rule.id} on {alert.target.host_alias} "
            f"({run_id}): {titles}. All {len(finding_views)} finding(s) verified against SHA-256 artifacts.",
            1500,
        )
    elif disposition == "suspected_threat":
        titles = "; ".join(f.title for f in accepted[:3])
        exec_summary = clamp_text(
            f"Layer 2 found {len(finding_views)} evidence-backed possible finding(s) for {alert.rule.id} "
            f"on {alert.target.host_alias} ({run_id}): {titles}. Active verification recommended.",
            1500,
        )
    elif disposition == "false_positive":
        exec_summary = clamp_text(
            f"Layer 2 completed bounded investigation ({run_id}) for {alert.rule.id} on "
            f"{alert.target.host_alias} with zero corroborated threat findings and zero coverage gaps.",
            1500,
        )
    else:
        gap_kinds = ", ".join(sorted({str(g.get("kind") or "gap") for g in gaps_raw})) or "incomplete_run"
        exec_summary = clamp_text(
            f"Layer 2 investigation ({run_id}) for {alert.rule.id} on {alert.target.host_alias} "
            f"was inconclusive due to coverage gaps ({gap_kinds}); zero findings corroborated.",
            1500,
        )

    hallucination_ok = _check_summary_grounding(exec_summary, accepted, run_id)

    summary_block = run_meta.get("summary") or {}
    authority = run_meta.get("authority")
    scope_authority = authority if authority in {"anchored", "self-signed"} else None

    investigation = InvestigationSection(
        run_id=run_id,
        skill=route.skill or "log_analysis",
        target_alias=route.target_alias or alert.target.host_alias,
        objective=route.objective or f"Investigate {alert.rule.id} on {alert.target.host_alias}.",
        provider_mode=provider_mode if provider_mode in {"live", "fixture", "auto"} else "live",  # type: ignore[arg-type]
        planner="llm" if planner == "llm" else "scripted",
        planner_fallback_reason=planner_fallback_reason,
        status=run_status,  # type: ignore[arg-type]
        stop_reason=run_meta.get("stop_reason"),
        disposition=disposition,
        overall_severity=overall_severity,
        executive_summary=exec_summary,
        workspace_url=f"/investigations?run={run_id}&view=overview",
        findings=finding_views,
        cross_checks=_build_cross_checks(correlations_raw, observations),
        evidence_gaps=[
            EvidenceGapView(
                id=str(g.get("id") or new_id("g")),
                kind=str(g.get("kind") or "partial_coverage"),
                capability=g.get("capability"),
                impact=str(g.get("impact") or ""),
            )
            for g in gaps_raw
        ],
        stats=InvestigationStats(
            steps=int(summary_block.get("steps") or 0),
            provider_calls=int(summary_block.get("provider_calls") or 0),
            observations=len(observations),
            findings=len(finding_views),
            gaps=len(gaps_raw),
            duration_ms=duration_ms,
        ),
        integrity=InvestigationIntegrity(
            chain_verified=chain_verified,
            all_findings_evidenced=(len(rejected) == 0 and len(finding_views) == len(accepted)),
            hallucination_checks_passed=hallucination_ok,
            rejected_findings_count=len(rejected),
            scope_authority=scope_authority,
        ),
    )

    # Enforce D31 / §8 High/Critical Non-Auto-Close Ceiling (T-11).
    if disposition in {"false_positive", "inconclusive"}:
        if alert.rule.severity in _HIGH_CEILING_SEVERITIES:
            pipeline_status: PipelineStatus = "awaiting_review"
            escalation = EscalationSection(
                triggered=False,
                governance_mode="not_triggered",
                priority=alert.rule.severity,  # type: ignore[arg-type]
                summary=(
                    f"D31 non-auto-close ceiling: {alert.rule.severity} alert {alert.alert_id} "
                    f"was uncorroborated in Layer 2 (disposition={disposition}) and MUST NOT "
                    "auto-close; held open in awaiting_review for Owner inspection."
                ),
                decision_source=None,
                model_id=None,
                proposed_actions=[],
            )
        else:
            pipeline_status = "filtered_noise"
            escalation = EscalationSection(
                triggered=False,
                governance_mode="not_triggered",
                priority=None,
                summary=(
                    f"Layer 2 filtered {alert.rule.severity} alert as noise "
                    f"(disposition={disposition}) with zero corroborated threat findings; "
                    "Layer 3 escalation was not triggered."
                ),
                decision_source=None,
                model_id=None,
                proposed_actions=[],
            )
    else:
        pipeline_status, escalation = EscalationEngine().escalate(
            alert=alert,
            disposition=disposition,
            overall_severity=overall_severity,
            findings=accepted,
            observations=observations,
            run_id=run_id,
            scope=scope,
            store=store,
        )

    return InvestigationResultV1(
        alert_id=alert.alert_id,
        detected_at=alert.detected_at,
        processed_at=utcnow(),
        pipeline_status=pipeline_status,
        alert_summary=_alert_summary(alert),
        investigation=investigation,
        escalation=escalation,
        error=None,
    )


def investigate_alert(
    alert: SiemAlertPayload,
    *,
    scope_path: Path,
    public_key_path: Path | None = None,
    dev_embedded_key: bool = False,
    root: Path | None = None,
    runs_root: Path | None = None,
    run_dir: Path | None = None,
    run_id: str | None = None,
    provider_mode: str = "live",
    model_backend: str = "scripted",
    model_id: str = "scripted-planner",
    endpoint: str | None = None,
    allow_remote: bool = False,
    api_key: str | None = None,
    strict: bool = True,
    mcp_config: Path | None = None,
    snapshot_path: Path | None = None,
    log_root: Path | None = None,
    fixture_root: Path | None = None,
    events_db_path: Path | None = None,
    triage_queue: AlertTriageQueue | None = None,
) -> InvestigationResultV1:
    """Run the full Layer 2 alert pipeline: Scope -> 0-token Router -> InvestigationLoop -> Filter."""
    started = time.monotonic()

    # Stage A.1: Fail-closed signed-scope verification before any model or tool runs.
    try:
        scope = load_scope(scope_path, public_key_path=public_key_path)
    except ScopeError as exc:
        return failed_result_v1(alert, f"signed scope verification failed: {exc}")

    # Stage A.2: 0-token deterministic routing & scope alias check.
    route = route_alert(alert, scope)
    if not route.in_scope or route.skill is None:
        return out_of_scope_result(alert, route.reason)

    # Optional serial/deduplicated triage queue gate.
    acquired = False
    if triage_queue is not None:
        ok, queue_reason = triage_queue.acquire(alert.alert_id)
        if not ok:
            return failed_result_v1(alert, queue_reason)
        acquired = True

    resolved_snapshot = snapshot_path
    if resolved_snapshot is None:
        candidate = default_web_snapshot_path()
        if candidate.is_file():
            resolved_snapshot = candidate

    alert_context = alert.model_dump(mode="json")
    used_planner = "scripted" if model_backend in {"scripted", "fake", "deterministic"} else "llm"
    fallback_reason: str | None = None

    def _make_request(backend: str, mdl: str, ep: str | None, remote: bool, rid: str | None) -> RunRequest:
        return RunRequest(
            objective=route.objective,
            skill=route.skill or "log_analysis",
            scope_path=Path(scope_path),
            public_key_path=Path(public_key_path) if public_key_path else None,
            dev_embedded_key=dev_embedded_key,
            root=Path(root) if root else Path.cwd(),
            runs_root=Path(runs_root) if runs_root else None,
            run_dir=Path(run_dir) if run_dir else None,
            run_id=rid,
            model_backend=backend,
            model_id=mdl,
            endpoint=ep,
            target_alias=route.target_alias if len(route.grant_aliases) == 1 else None,
            grant_aliases=route.grant_aliases,
            strict=strict,
            mcp_config=Path(mcp_config) if mcp_config else None,
            allow_remote=remote,
            api_key=api_key,
            snapshot_path=resolved_snapshot,
            fixture_root=Path(fixture_root) if fixture_root else None,
            log_root=Path(log_root) if log_root else None,
            provider_mode=provider_mode,
            alert_context=alert_context,
            log_files=route.log_files,
            events_db_path=Path(events_db_path) if events_db_path else None,
        )

    try:
        try:
            artifacts = execute_run(_make_request(model_backend, model_id, endpoint, allow_remote, run_id))
            if used_planner == "llm" and artifacts.summary.status != "completed":
                fallback_reason = (
                    f"LLM planner run {artifacts.run_id} ended with status="
                    f"{artifacts.summary.status} ({artifacts.stop_reason or 'unknown'})"
                )
                used_planner = "scripted"
                artifacts = execute_run(_make_request("scripted", "scripted-planner", None, False, run_id))
        except HarnessError as exc:
            if used_planner == "llm":
                fallback_reason = f"LLM planner failed: {exc}"
                used_planner = "scripted"
                artifacts = execute_run(_make_request("scripted", "scripted-planner", None, False, run_id))
            else:
                result = failed_result_v1(alert, str(exc))
                if acquired and triage_queue is not None:
                    triage_queue.complete(alert.alert_id, status="failed")
                return result

        elapsed_ms = int((time.monotonic() - started) * 1000)
        result = filter_alert_run(
            alert=alert,
            route=route,
            run_dir=artifacts.run_dir,
            provider_mode=provider_mode,
            planner=used_planner,
            planner_fallback_reason=fallback_reason,
            duration_ms=elapsed_ms,
            scope=scope,
        )
        if acquired and triage_queue is not None:
            triage_queue.complete(
                alert.alert_id,
                status=result.pipeline_status,
                run_id=result.investigation.run_id if result.investigation else None,
            )
        return result
    except Exception as exc:  # noqa: BLE001
        if acquired and triage_queue is not None:
            triage_queue.complete(alert.alert_id, status="failed")
        return failed_result_v1(alert, f"unexpected pipeline failure: {exc}")
