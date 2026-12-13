"""Layer 3 Escalation Engine — strict 4-tier governance routing, auto-execution for Tier 0/1,
human-gated pausing for Tier 2, and hard advisory-only refusal for Tier 3 (Issue #13).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Collection, Literal, Mapping, Sequence

from harness.artifacts import ArtifactStore
from harness.escalation.models import (
    ActionExecutionResult,
    ActionType,
    Disposition,
    EscalationSection,
    OverallSeverity,
    PipelineStatus,
    ProposedAction,
    SiemAlertPayload,
)
from harness.escalation.tiers import (
    ACTION_CATALOGUE,
    ACTION_TEMPLATES,
    APPROVAL_VALIDITY_SECONDS,
    DEFAULT_OWNER_ALLOWLIST_IPS,
    DEFAULT_ROLLBACK_TTL_SECONDS,
    canonical_action_hash,
    is_tier3_action,
    tier_for_action_type,
    validate_template_parameters,
)
from harness.models import Finding, Observation, ScopeFile
from harness.util import canonical_json, clamp_text, iso, new_id, strip_control_chars, utcnow

_ACTIVE_ATTACK_RULES = frozenset(
    {
        "auth_bruteforce",
        "auth_success_after_burst",
        "http_auth_burst",
        "http_sqli_probe",
        "http_cmd_injection_probe",
        "http_xss_probe",
        "http_traversal_probe",
        "http_404_burst",
        "http_probe_campaign",
    }
)
_WEB_ATTACK_RULES = frozenset(
    {
        "http_auth_burst",
        "http_sqli_probe",
        "http_cmd_injection_probe",
        "http_xss_probe",
        "http_traversal_probe",
        "http_404_burst",
        "http_probe_campaign",
    }
)
_SSH_COMPROMISE_RULES = frozenset({"auth_success_after_burst"})


def extract_verified_evidence_ips(
    findings: Sequence[Finding],
    observations: Mapping[str, Observation],
) -> list[str]:
    """Return all valid IP addresses present in verified current-run finding evidence (GOV-04)."""
    ips: list[str] = []
    for f in findings:
        for claim in f.claims:
            for obs_id in claim.supports:
                obs = observations.get(obs_id)
                if obs is None or not isinstance(obs.value, dict):
                    continue
                for field_name in ("top_source", "top_auth_source", "top_404_source", "src_ip"):
                    val = obs.value.get(field_name)
                    if isinstance(val, str) and val.strip():
                        ip_str = val.strip()
                        try:
                            ipaddress.ip_address(ip_str)
                        except ValueError:
                            continue
                        if ip_str not in ips:
                            ips.append(ip_str)
    return ips


def _pick_blockable_ip(
    alert: SiemAlertPayload,
    evidence_ips: Sequence[str],
    owner_allowlist: Collection[str],
) -> str | None:
    protected = set(DEFAULT_OWNER_ALLOWLIST_IPS) | set(owner_allowlist)
    alert_ip = alert.actor.src_ip.strip() if alert.actor and alert.actor.src_ip else None
    ordered = ([alert_ip] if alert_ip and alert_ip in evidence_ips else []) + list(evidence_ips)
    for ip_str in ordered:
        if ip_str in protected:
            continue
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_link_local:
            continue
        return ip_str
    return None


def _pick_observed_username(
    alert: SiemAlertPayload,
    findings: Sequence[Finding],
    observations: Mapping[str, Observation],
) -> str | None:
    candidates: list[str] = []
    if alert.actor and alert.actor.user:
        candidates.append(alert.actor.user.strip())
    for f in findings:
        for claim in f.claims:
            for obs_id in claim.supports:
                obs = observations.get(obs_id)
                if obs is None or not isinstance(obs.value, dict):
                    continue
                for key in ("user", "user_name", "username"):
                    val = obs.value.get(key)
                    if isinstance(val, str) and val.strip() and val.strip().lower() != "unknown":
                        candidates.append(val.strip())
    for cand in candidates:
        if cand and cand.lower() not in {"root", "admin", "administrator", "unknown"}:
            return cand
    return None


def _pick_observed_route(
    findings: Sequence[Finding],
    observations: Mapping[str, Observation],
) -> str | None:
    for f in findings:
        for claim in f.claims:
            for obs_id in claim.supports:
                obs = observations.get(obs_id)
                if obs is None or not isinstance(obs.value, dict):
                    continue
                path = obs.value.get("path")
                if isinstance(path, str) and path.startswith("/"):
                    base_route = path.split("?", 1)[0].strip()
                    if base_route.startswith("/") and ".." not in base_route and len(base_route) <= 120:
                        return base_route
    return None


def _record_local_audit_artifact(
    store: ArtifactStore | None,
    *,
    action_id: str,
    action_type: str,
    template_id: str,
    target_alias: str,
    params: Mapping[str, Any],
    summary: str,
    executed_at: datetime,
) -> str | None:
    """Persist an immutable SHA-256 audit artifact for Tier 0/1 autonomous actions."""
    if store is None:
        return None
    payload = canonical_json(
        {
            "action_id": action_id,
            "action_type": action_type,
            "template_id": template_id,
            "target_alias": target_alias,
            "parameters": dict(params),
            "executed_at": iso(executed_at),
            "summary": summary,
        }
    ).encode("utf-8")
    meta = store.put(
        payload,
        media_type="application/vnd.harness.escalation-action+json",
        producer="native:escalation_engine",
    )
    return meta.digest


@dataclass
class EscalationEngine:
    """Deterministic 4-tier Layer 3 escalation and incident-handling engine (D30, Issue #13)."""

    owner_allowlist: frozenset[str] = field(default_factory=lambda: DEFAULT_OWNER_ALLOWLIST_IPS)
    rollback_ttl_seconds: int = DEFAULT_ROLLBACK_TTL_SECONDS
    approval_validity_seconds: int = APPROVAL_VALIDITY_SECONDS

    def evaluate_proposal(
        self,
        *,
        action_type: ActionType,
        template_id: str,
        title: str,
        target_alias: str,
        parameters: Mapping[str, Any],
        supporting_finding_ids: Sequence[str],
        rationale: str,
        valid_finding_ids: Collection[str],
        scope: ScopeFile | None = None,
        evidence_ips: Collection[str] | None = None,
        store: ArtifactStore | None = None,
        spotlighted_t3_excerpt: str | None = None,
        force_execute: bool = False,
        now: datetime | None = None,
    ) -> ProposedAction:
        """Evaluate a single proposed action through fixed tier gating and T-09/T-12 validation.

        Guarantees:
          * Tier 0 & Tier 1: auto-executed immediately (`status="executed"`) when valid & grounded.
          * Tier 2: NEVER auto-executed (even if `force_execute=True`); emits `approval_status="pending"`
            with `ttl_seconds`, `expires_at`, `args_sha256`, `rollback_action`, and `rollback_params`.
          * Tier 3: ALWAYS `policy_verdict="deny"` and `execution_result.status="not_executed"`.
            If `force_execute=True`, returns `approval_status="denied_by_policy"` (`T-09`);
            otherwise emits structured human-only `approval_status="advisory"`.
          * Invalid template/parameters (`T-12`), ungrounded finding IDs (`GOV-05`), or out-of-scope
            targets are hard-denied (`policy_verdict="deny"`, `approval_status="denied_by_policy"`).
        """
        when = now or utcnow()
        action_id = f"act-{template_id[:3].lower()}-{new_id('', 4)[1:]}"
        spec = tier_for_action_type(action_type)
        if spec is None:
            return self._denied_action(
                action_id=action_id,
                action_type="harden_service_config",
                title=title,
                target_alias=target_alias,
                parameters=dict(parameters),
                supporting_finding_ids=list(supporting_finding_ids) or ["ungrounded"],
                rationale=rationale,
                risk_level="HIGH",
                reasons=["unknown_action_type"],
            )

        # GOV-05: Every action must reference at least one validated Layer 2 finding ID.
        valid_set = set(valid_finding_ids)
        grounded_ids = [fid for fid in supporting_finding_ids if fid in valid_set]
        if not grounded_ids:
            return self._denied_action(
                action_id=action_id,
                action_type=action_type,
                title=title,
                target_alias=target_alias,
                parameters=dict(parameters),
                supporting_finding_ids=list(supporting_finding_ids) or ["missing_finding_id"],
                rationale=rationale,
                risk_level=spec.risk_level,
                reasons=["ungrounded_finding_ids"],
            )

        # Validate template ID + parameters + scope + evidence grounding (T-12 / GOV-04).
        validation = validate_template_parameters(
            template_id=template_id,
            action_type=action_type,
            target_alias=target_alias,
            parameters=parameters,
            scope=scope,
            evidence_ips=evidence_ips,
            owner_allowlist=self.owner_allowlist,
        )

        # Tier 3 hard boundary (T-09 / GOV-01): ZERO execution path, even if force_execute=True.
        if spec.tier == 3 or is_tier3_action(action_type, template_id):
            if force_execute or not validation.valid:
                reasons = ["tier3_no_execution_path"]
                if force_execute:
                    reasons.append("tier3_execution_refused")
                reasons.extend(r for r in validation.reasons if r not in reasons)
                return self._denied_action(
                    action_id=action_id,
                    action_type=action_type,
                    title=title,
                    target_alias=target_alias,
                    parameters={**validation.canonical_params, "template_id": template_id, "tier": 3},
                    supporting_finding_ids=grounded_ids,
                    rationale=rationale,
                    risk_level="HIGH",
                    reasons=reasons,
                    output_summary="Hard-refused by PolicyEngine (T-09): Tier 3 host-wide OS mutations have no execution path.",
                )

            enriched_params = {
                **validation.canonical_params,
                "template_id": template_id,
                "tier": 3,
            }
            return ProposedAction(
                action_id=action_id,
                action_type=action_type,
                title=clamp_text(title, 200),
                target_alias=target_alias,
                parameters=enriched_params,
                supporting_finding_ids=grounded_ids,
                rationale=clamp_text(rationale, 600),
                risk_level="HIGH",
                policy_verdict="deny",
                policy_reasons=["tier3_no_execution_path"],
                approval_status="advisory",
                execution_result=ActionExecutionResult(
                    status="not_executed",
                    executed_at=None,
                    output_summary="Advisory only (Tier 3): Owner must verify prerequisite and apply manually.",
                    artifact_sha256=None,
                ),
            )

        # Reject invalid template/parameter values for Tier 0/1/2 (T-12).
        if not validation.valid or validation.template is None:
            return self._denied_action(
                action_id=action_id,
                action_type=action_type,
                title=title,
                target_alias=target_alias,
                parameters=dict(parameters),
                supporting_finding_ids=grounded_ids,
                rationale=rationale,
                risk_level=spec.risk_level,
                reasons=["template_validation_failed", *validation.reasons],
                output_summary=f"Denied by template validator (T-12): {', '.join(validation.reasons)}.",
            )

        template = validation.template

        # Tier 0 & Tier 1: autonomous execution with full SHA-256 audit logging.
        if spec.tier in (0, 1):
            tier_reason = "tier0_autonomous_read_only" if spec.tier == 0 else "tier1_autonomous_local_safe"
            enriched_params = {
                **validation.canonical_params,
                "template_id": template.template_id,
                "tier": spec.tier,
            }
            output_summary = clamp_text(
                f"Tier {spec.tier} action {template.template_id} auto-executed on {target_alias} "
                f"for {len(grounded_ids)} validated finding(s).",
                600,
            )
            artifact_sha = _record_local_audit_artifact(
                store,
                action_id=action_id,
                action_type=action_type,
                template_id=template.template_id,
                target_alias=target_alias,
                params=enriched_params,
                summary=output_summary,
                executed_at=when,
            )
            return ProposedAction(
                action_id=action_id,
                action_type=action_type,
                title=clamp_text(title, 200),
                target_alias=target_alias,
                parameters=enriched_params,
                supporting_finding_ids=grounded_ids,
                rationale=clamp_text(rationale, 600),
                risk_level="LOW",
                policy_verdict="allow",
                policy_reasons=["risk_low", tier_reason],
                approval_status="auto_approved",
                execution_result=ActionExecutionResult(
                    status="executed",
                    executed_at=when,
                    output_summary=output_summary,
                    artifact_sha256=artifact_sha,
                ),
            )

        # Tier 2: NEVER auto-executed. Attach APR-02 args_sha256, APR-03 expires_at, and rollback metadata.
        if force_execute:
            return self._denied_action(
                action_id=action_id,
                action_type=action_type,
                title=title,
                target_alias=target_alias,
                parameters=dict(validation.canonical_params),
                supporting_finding_ids=grounded_ids,
                rationale=rationale,
                risk_level="MEDIUM",
                reasons=["tier2_requires_owner_approval", "unapproved_execution_refused"],
                output_summary="Denied by PolicyEngine (T-09): Tier 2 reversible containment cannot execute without Owner approval.",
            )

        ttl_seconds = int(validation.canonical_params.get("ttl_seconds") or self.rollback_ttl_seconds)
        canonical_params = {
            **validation.canonical_params,
            "ttl_seconds": ttl_seconds,
            "duration_minutes": max(1, ttl_seconds // 60),
        }
        args_hash = canonical_action_hash(
            action_type=action_type,
            target_alias=target_alias,
            template_id=template.template_id,
            params=canonical_params,
        )
        expires_at = when + timedelta(seconds=self.approval_validity_seconds)
        rollback_params = _build_rollback_params(template.template_id, target_alias, canonical_params)

        enriched_params: dict[str, Any] = {
            **canonical_params,
            "template_id": template.template_id,
            "tier": 2,
            "expires_at": iso(expires_at),
            "args_sha256": args_hash,
            "rollback_action": template.rollback_action,
            "rollback_params": rollback_params,
        }
        if spotlighted_t3_excerpt:
            enriched_params["spotlighted_t3_excerpt"] = clamp_text(
                strip_control_chars(spotlighted_t3_excerpt), 300
            )

        return ProposedAction(
            action_id=action_id,
            action_type=action_type,
            title=clamp_text(title, 200),
            target_alias=target_alias,
            parameters=enriched_params,
            supporting_finding_ids=grounded_ids,
            rationale=clamp_text(rationale, 600),
            risk_level="MEDIUM",
            policy_verdict="ask",
            policy_reasons=["tier2_reversible_ask", "tainted_arguments_t3"],
            approval_status="pending",
            execution_result=ActionExecutionResult(
                status="not_executed",
                executed_at=None,
                output_summary=(
                    f"Paused by PolicyEngine: Tier 2 reversible action ({template.template_id}) "
                    f"awaits Owner approval before {iso(expires_at)} (auto-rollback TTL {ttl_seconds}s)."
                ),
                artifact_sha256=None,
            ),
        )

    def escalate(
        self,
        *,
        alert: SiemAlertPayload,
        disposition: Disposition,
        overall_severity: OverallSeverity,
        findings: Sequence[Finding],
        observations: Mapping[str, Observation],
        run_id: str,
        scope: ScopeFile | None = None,
        store: ArtifactStore | None = None,
        now: datetime | None = None,
    ) -> tuple[PipelineStatus, EscalationSection]:
        """Run full Layer 3 escalation for a validated Layer 2 investigation."""
        when = now or utcnow()
        if disposition not in {"confirmed_threat", "suspected_threat"} or not findings:
            return (
                "filtered_noise",
                EscalationSection(
                    triggered=False,
                    governance_mode="not_triggered",
                    priority=None,
                    summary="Layer 3 was not triggered because Layer 2 did not corroborate a threat.",
                    decision_source=None,
                    model_id=None,
                    proposed_actions=[],
                ),
            )

        finding_ids = [f.id for f in findings]
        valid_ids = set(finding_ids)
        all_cves = sorted({c for f in findings for c in f.cve})
        rule_ids = {c.rule_id for f in findings for c in f.claims if c.rule_id}
        evidence_ips = extract_verified_evidence_ips(findings, observations)
        priority: Any = (
            overall_severity
            if overall_severity in {"critical", "high", "medium", "low"}
            else (alert.rule.severity if alert.rule.severity in {"critical", "high", "medium", "low"} else "medium")
        )
        t3_excerpt = alert.evidence_context.raw_excerpt[0] if alert.evidence_context.raw_excerpt else None

        actions: list[ProposedAction] = []

        # --- Tier 0: Autonomous incident record + CVE enrichment ---
        actions.append(
            self.evaluate_proposal(
                action_type="create_incident_record",
                template_id="incident_record",
                title=f"Record verified {disposition.replace('_', ' ')} on {alert.target.host_alias}",
                target_alias=alert.target.host_alias,
                parameters={
                    "severity": priority,
                    "run_id": run_id,
                    "cve_ids": all_cves,
                    "finding_count": len(finding_ids),
                },
                supporting_finding_ids=finding_ids,
                rationale="Persist verified Layer 2 findings and SHA-256 artifact digests into the AEGIS incident ledger.",
                valid_finding_ids=valid_ids,
                scope=scope,
                store=store,
                now=when,
            )
        )
        if all_cves:
            cve_fids = [f.id for f in findings if f.cve] or finding_ids
            actions.append(
                self.evaluate_proposal(
                    action_type="enrich_cve_advisory",
                    template_id="cve_enrichment",
                    title=f"Enrich incident with offline snapshot details for {', '.join(all_cves[:3])}",
                    target_alias=alert.target.host_alias,
                    parameters={"cve_ids": all_cves, "run_id": run_id, "severity": priority},
                    supporting_finding_ids=cve_fids,
                    rationale="Attach deterministic offline CVE snapshot metadata (CVSS/CPE range) to verified findings.",
                    valid_finding_ids=valid_ids,
                    scope=scope,
                    store=store,
                    now=when,
                )
            )

        # --- Tier 1: Autonomous bounded local containment / alerting ---
        if disposition == "confirmed_threat":
            actions.append(
                self.evaluate_proposal(
                    action_type="tag_host_risk",
                    template_id="host_risk_tag",
                    title=f"Tag {alert.target.host_alias} with local risk marker ({priority})",
                    target_alias=alert.target.host_alias,
                    parameters={
                        "risk_tag": f"active_{priority}_threat",
                        "run_id": run_id,
                        "ttl_seconds": self.rollback_ttl_seconds,
                        "reason": f"Corroborated {alert.rule.id}",
                    },
                    supporting_finding_ids=finding_ids,
                    rationale="Apply a bounded local risk marker in AEGIS inventory for correlated threat visibility.",
                    valid_finding_ids=valid_ids,
                    scope=scope,
                    store=store,
                    now=when,
                )
            )
        if priority in {"high", "critical"}:
            actions.append(
                self.evaluate_proposal(
                    action_type="notify_admin",
                    template_id="admin_notification",
                    title=f"Alert Owner of {priority} {disposition.replace('_', ' ')} on {alert.target.host_alias}",
                    target_alias=alert.target.host_alias,
                    parameters={
                        "severity": priority,
                        "channel": "aegis_dashboard",
                        "run_id": run_id,
                    },
                    supporting_finding_ids=finding_ids,
                    rationale="Notify the Owner via the local dashboard channel for high/critical verified findings.",
                    valid_finding_ids=valid_ids,
                    scope=scope,
                    store=store,
                    now=when,
                )
            )

        # --- Tier 2: Human-gated reversible containment ---
        attacker_ip = _pick_blockable_ip(alert, evidence_ips, self.owner_allowlist)
        if attacker_ip and (rule_ids & _ACTIVE_ATTACK_RULES):
            is_web = bool(rule_ids & _WEB_ATTACK_RULES)
            observed_route = _pick_observed_route(findings, observations) if is_web else None
            if is_web and "http_404_burst" in rule_ids and observed_route and not (rule_ids & {"http_sqli_probe", "http_cmd_injection_probe", "http_xss_probe"}):
                tier2_template = "rate_limit_route"
                tier2_params: dict[str, Any] = {
                    "src_ip": attacker_ip,
                    "route": observed_route,
                    "requests_per_minute": 10,
                    "port": alert.target.port_hint or 80,
                    "ttl_seconds": self.rollback_ttl_seconds,
                }
                tier2_title = f"Rate-limit {attacker_ip} on {observed_route} ({alert.target.host_alias})"
            elif is_web:
                tier2_template = "block_ip_waf"
                tier2_params = {
                    "src_ip": attacker_ip,
                    "port": alert.target.port_hint or 80,
                    "ttl_seconds": self.rollback_ttl_seconds,
                }
                if observed_route:
                    tier2_params["route"] = observed_route
                tier2_title = f"Temporarily block source IP {attacker_ip} at WAF on {alert.target.host_alias}"
            else:
                tier2_template = "block_ip_nftables"
                tier2_params = {
                    "src_ip": attacker_ip,
                    "port": alert.target.port_hint or 22,
                    "protocol": "tcp",
                    "ttl_seconds": self.rollback_ttl_seconds,
                }
                tier2_title = f"Temporarily block source IP {attacker_ip} via nftables on {alert.target.host_alias}"

            actions.append(
                self.evaluate_proposal(
                    action_type="block_source_ip",
                    template_id=tier2_template,
                    title=tier2_title,
                    target_alias=alert.target.host_alias,
                    parameters=tier2_params,
                    supporting_finding_ids=finding_ids,
                    rationale=(
                        f"Source IP {attacker_ip} is corroborated in current-run artifacts; a temporary "
                        f"{self.rollback_ttl_seconds // 60}-minute reversible containment halts ongoing probing pending Owner approval."
                    ),
                    valid_finding_ids=valid_ids,
                    scope=scope,
                    evidence_ips=evidence_ips,
                    spotlighted_t3_excerpt=t3_excerpt,
                    now=when,
                )
            )

        # Tier 2 session revocation when post-burst SSH login or auth compromise is suspected
        if rule_ids & _SSH_COMPROMISE_RULES:
            observed_user = _pick_observed_username(alert, findings, observations)
            if observed_user:
                actions.append(
                    self.evaluate_proposal(
                        action_type="revoke_user_session",
                        template_id="revoke_session",
                        title=f"Revoke active sessions for {observed_user} on {alert.target.host_alias}",
                        target_alias=alert.target.host_alias,
                        parameters={
                            "username": observed_user,
                            "service": alert.target.service_hint or "sshd",
                            "ttl_seconds": self.rollback_ttl_seconds,
                            **({"src_ip": attacker_ip} if attacker_ip else {}),
                        },
                        supporting_finding_ids=finding_ids,
                        rationale=(
                            f"A successful login for {observed_user} followed a failed-login burst; "
                            "revoking active sessions forces re-authentication pending Owner approval."
                        ),
                        valid_finding_ids=valid_ids,
                        scope=scope,
                        evidence_ips=evidence_ips,
                        spotlighted_t3_excerpt=t3_excerpt,
                        now=when,
                    )
                )

        # --- Tier 3: Human-only advisories (ZERO execution path) ---
        if all_cves:
            cve_fids = [f.id for f in findings if f.cve] or finding_ids
            service_label = alert.target.service_hint or "exposed_service"
            actions.append(
                self.evaluate_proposal(
                    action_type="harden_service_config",
                    template_id="advisory_harden_service_config",
                    title=f"Advisory: upgrade/harden {service_label} for {', '.join(all_cves[:3])} on {alert.target.host_alias}",
                    target_alias=alert.target.host_alias,
                    parameters={
                        "service": service_label,
                        "cve_ids": all_cves,
                        "prerequisite": (
                            "Verify backup administrative access (e.g., key-based login in a separate session) "
                            "before modifying service configuration or restarting daemons."
                        ),
                        "runbook_steps": [
                            f"Confirm installed package version on {alert.target.host_alias} against {', '.join(all_cves[:3])}.",
                            "Apply vendor security update during a maintenance window and validate config syntax before reload.",
                            "Re-run a bounded verification scan to confirm the exposed banner version is updated.",
                        ],
                    },
                    supporting_finding_ids=cve_fids,
                    rationale=(
                        "Tier 3 host-wide package upgrades and service configuration mutations have no system "
                        "execution path (GOV-01); delivered strictly as a human-only advisory with lockout prerequisite (GOV-06)."
                    ),
                    valid_finding_ids=valid_ids,
                    scope=scope,
                    now=when,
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
                        f"Layer 3 auto-executed Tier 0/1 local actions ({run_id}) and paused Tier 2 "
                        "reversible containment action(s) awaiting explicit Owner approval."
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
                        f"Layer 3 recorded the incident ({run_id}) and emitted Tier 3 human-only advisory "
                        "guidance (no system execution path for host-wide OS changes)."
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
                summary=f"Layer 3 automatically handled verified threat via Tier 0/1 LOW-risk action(s) ({run_id}).",
                decision_source="deterministic_policy",
                model_id=None,
                proposed_actions=actions,
            ),
        )

    @staticmethod
    def _denied_action(
        *,
        action_id: str,
        action_type: ActionType,
        title: str,
        target_alias: str,
        parameters: dict[str, Any],
        supporting_finding_ids: list[str],
        rationale: str,
        risk_level: Literal["LOW", "MEDIUM", "HIGH"],
        reasons: list[str],
        output_summary: str = "Denied by PolicyEngine.",
    ) -> ProposedAction:
        return ProposedAction(
            action_id=action_id,
            action_type=action_type,
            title=clamp_text(title, 200),
            target_alias=target_alias,
            parameters=parameters,
            supporting_finding_ids=supporting_finding_ids,
            rationale=clamp_text(rationale, 600),
            risk_level=risk_level,
            policy_verdict="deny",
            policy_reasons=reasons,
            approval_status="denied_by_policy",
            execution_result=ActionExecutionResult(
                status="not_executed",
                executed_at=None,
                output_summary=clamp_text(output_summary, 600),
                artifact_sha256=None,
            ),
        )


def _build_rollback_params(
    template_id: str,
    target_alias: str,
    params: Mapping[str, Any],
) -> dict[str, Any]:
    if template_id == "block_ip_nftables":
        return {
            "target_alias": target_alias,
            "src_ip": params["src_ip"],
            "port": params["port"],
            "protocol": params.get("protocol", "tcp"),
        }
    if template_id == "block_ip_waf":
        out = {"target_alias": target_alias, "src_ip": params["src_ip"]}
        if "route" in params:
            out["route"] = params["route"]
        return out
    if template_id == "rate_limit_route":
        return {
            "target_alias": target_alias,
            "src_ip": params["src_ip"],
            "route": params["route"],
        }
    if template_id in {"revoke_session", "disable_compromised_account"}:
        return {
            "target_alias": target_alias,
            "username": params["username"],
        }
    if template_id == "isolate_container":
        return {
            "target_alias": target_alias,
            "container_alias": params["container_alias"],
            **({"network_name": params["network_name"]} if "network_name" in params else {}),
        }
    if template_id == "stop_lab_service":
        return {
            "target_alias": target_alias,
            "service_name": params["service_name"],
        }
    return {"target_alias": target_alias}
