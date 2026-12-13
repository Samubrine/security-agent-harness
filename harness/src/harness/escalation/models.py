"""Frozen Pydantic contracts for Layer 1 -> Layer 2 -> Layer 3 -> UI payloads.

Matches:
  * docs/contracts/siem_alert_v1.schema.json
  * docs/contracts/investigation_result_v1.schema.json
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)


SiemSeverity = Literal["info", "low", "medium", "high", "critical"]
AlertCategory = Literal[
    "authentication",
    "web_attack",
    "port_scan",
    "service_anomaly",
    "vulnerability",
    "policy_drift",
    "other",
]


class AlertRule(_StrictModel):
    id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=200)
    category: AlertCategory | None = None
    severity: SiemSeverity


class AlertTarget(_StrictModel):
    host_alias: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    ip: str | None = Field(default=None, max_length=64)
    service_hint: str | None = Field(default=None, max_length=64)
    port_hint: int | None = Field(default=None, ge=1, le=65535)


class AlertActor(_StrictModel):
    src_ip: str | None = Field(default=None, max_length=64)
    user: str | None = Field(default=None, max_length=128)
    user_agent: str | None = Field(default=None, max_length=512)


class AlertEvidenceContext(_StrictModel):
    log_alias: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._-]{1,64}$")
    log_file: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._/-]{1,128}$")
    event_count: int | None = Field(default=None, ge=1)
    window_seconds: int | None = Field(default=None, ge=1)
    raw_excerpt: list[str] = Field(min_length=1, max_length=20)


class SiemAlertPayload(_StrictModel):
    schema_version: Literal["1.0"] = "1.0"
    alert_id: str = Field(pattern=r"^[A-Za-z0-9._:-]{4,128}$")
    detected_at: datetime
    siem_source: str = Field(min_length=1, max_length=64)
    rule: AlertRule
    target: AlertTarget
    actor: AlertActor | None = None
    evidence_context: AlertEvidenceContext
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("detected_at")
    @classmethod
    def _detected_at_is_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("detected_at must be timezone-aware (RFC 3339 with offset)")
        return value


PipelineStatus = Literal[
    "queued",
    "investigating",
    "filtered_noise",
    "awaiting_review",
    "out_of_scope",
    "awaiting_approval",
    "handled",
    "failed",
]
Disposition = Literal[
    "confirmed_threat",
    "suspected_threat",
    "false_positive",
    "inconclusive",
]
OverallSeverity = Literal["critical", "high", "medium", "low", "info", "none"]
GovernanceMode = Literal[
    "auto_executed",
    "awaiting_user_approval",
    "advisory",
    "denied",
    "not_triggered",
]
ActionType = Literal[
    "create_incident_record",
    "enrich_cve_advisory",
    "notify_admin",
    "tag_host_risk",
    "block_source_ip",
    "isolate_container",
    "stop_lab_service",
    "revoke_user_session",
    "harden_service_config",
    "isolate_host",
]
ApprovalStatus = Literal[
    "auto_approved",
    "pending",
    "approved",
    "declined",
    "advisory",
    "denied_by_policy",
]


class AlertSummary(_StrictModel):
    siem_source: str
    rule_id: str
    rule_name: str
    siem_severity: SiemSeverity
    host_alias: str
    src_ip: str | None = None
    log_file: str | None = None


class InvestigationClaimView(_StrictModel):
    id: str
    statement: str
    assertion: Literal["observed", "rule_derived", "llm_hypothesis"]
    confidence: str
    supports: list[str] = Field(min_length=1)
    caveats: list[str] = Field(default_factory=list)


class InvestigationEvidenceRef(_StrictModel):
    artifact_sha256: str = Field(pattern=r"^sha256:[a-f0-9]{64}$")
    provider: str
    media_type: str | None = None
    byte_start: int = Field(ge=0)
    byte_end: int = Field(ge=0)
    excerpt: str | None = Field(default=None, max_length=500)


class InvestigationFindingView(_StrictModel):
    id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    severity: Literal["critical", "high", "medium", "low", "info", "unknown"]
    status: Literal["confirmed", "possible"]
    cves: list[str] = Field(default_factory=list)
    cpes: list[str] = Field(default_factory=list)
    narrative: str | None = None
    claims: list[InvestigationClaimView] = Field(min_length=1)
    evidence_refs: list[InvestigationEvidenceRef] = Field(min_length=1)


class CrossCheckSource(_StrictModel):
    provider: str
    version: str | None = None


class CrossCheckView(_StrictModel):
    subject: str
    relation: Literal["agreement", "conflict", "corroboration"]
    sources: list[CrossCheckSource]


class EvidenceGapView(_StrictModel):
    id: str
    kind: str
    capability: str | None = None
    impact: str


class InvestigationStats(_StrictModel):
    steps: int = Field(ge=0)
    provider_calls: int = Field(ge=0)
    observations: int = Field(ge=0)
    findings: int = Field(ge=0)
    gaps: int = Field(ge=0)
    duration_ms: int | None = Field(default=None, ge=0)


class InvestigationIntegrity(_StrictModel):
    chain_verified: bool
    all_findings_evidenced: bool
    hallucination_checks_passed: bool
    rejected_findings_count: int = Field(ge=0)
    scope_authority: Literal["anchored", "self-signed"] | None = None


class InvestigationSection(_StrictModel):
    run_id: str = Field(pattern=r"^run-[A-Za-z0-9T-]{4,64}$")
    skill: Literal["port_scan", "log_analysis", "version_check", "entry_point"]
    target_alias: str
    objective: str = Field(min_length=1, max_length=300)
    provider_mode: Literal["live", "fixture", "auto"]
    planner: Literal["llm", "scripted"]
    planner_fallback_reason: str | None = None
    status: Literal["completed", "failed", "budget_exhausted", "denied"]
    stop_reason: str | None = None
    disposition: Disposition
    overall_severity: OverallSeverity
    executive_summary: str = Field(min_length=1, max_length=1500)
    workspace_url: str | None = None
    findings: list[InvestigationFindingView]
    cross_checks: list[CrossCheckView] = Field(default_factory=list)
    evidence_gaps: list[EvidenceGapView] = Field(default_factory=list)
    stats: InvestigationStats
    integrity: InvestigationIntegrity


class ActionExecutionResult(_StrictModel):
    status: Literal["executed", "not_executed", "skipped", "failed"]
    executed_at: datetime | None = None
    output_summary: str | None = Field(default=None, max_length=600)
    artifact_sha256: str | None = Field(default=None, pattern=r"^sha256:[a-f0-9]{64}$")


class ProposedAction(_StrictModel):
    action_id: str = Field(pattern=r"^act-[A-Za-z0-9_-]{4,64}$")
    action_type: ActionType
    title: str = Field(min_length=1, max_length=200)
    target_alias: str
    parameters: dict[str, Any] = Field(default_factory=dict)
    supporting_finding_ids: list[str] = Field(min_length=1)
    rationale: str = Field(min_length=1, max_length=600)
    risk_level: Literal["LOW", "MEDIUM", "HIGH"]
    policy_verdict: Literal["allow", "ask", "deny"]
    policy_reasons: list[str]
    approval_status: ApprovalStatus
    execution_result: ActionExecutionResult

    @model_validator(mode="after")
    def _tier3_is_advisory_only(self) -> ProposedAction:
        """GOV-01: HIGH-risk (Tier 3) actions are never allowed and never executed."""
        if self.risk_level != "HIGH":
            return self
        if self.policy_verdict != "deny":
            raise ValueError("HIGH-risk actions require policy_verdict='deny'")
        if self.approval_status not in {"advisory", "denied_by_policy", "declined"}:
            raise ValueError(
                "HIGH-risk actions require approval_status advisory, denied_by_policy or declined"
            )
        if self.execution_result.status != "not_executed":
            raise ValueError("HIGH-risk actions require execution_result.status='not_executed'")
        return self


class EscalationSection(_StrictModel):
    triggered: bool
    governance_mode: GovernanceMode
    priority: Literal["low", "medium", "high", "critical"] | None = None
    summary: str = Field(min_length=1, max_length=1000)
    decision_source: Literal["llm_planner", "deterministic_policy"] | None = None
    model_id: str | None = None
    proposed_actions: list[ProposedAction] = Field(default_factory=list)


class InvestigationResultV1(_StrictModel):
    schema_version: Literal["1.0"] = "1.0"
    alert_id: str = Field(pattern=r"^[A-Za-z0-9._:-]{4,128}$")
    detected_at: datetime
    processed_at: datetime
    pipeline_status: PipelineStatus
    alert_summary: AlertSummary
    investigation: InvestigationSection | None
    escalation: EscalationSection | None
    error: str | None = None

    @model_validator(mode="after")
    def _pipeline_status_invariants(self) -> InvestigationResultV1:
        """Mirror the ``allOf`` if/then blocks of ``investigation_result_v1.schema.json``."""
        status = self.pipeline_status
        esc = self.escalation
        actions = esc.proposed_actions if esc is not None else []

        if status == "out_of_scope":
            if self.investigation is not None:
                raise ValueError("pipeline_status='out_of_scope' requires investigation=None")
        elif status in {"filtered_noise", "awaiting_review", "awaiting_approval", "handled"}:
            if self.investigation is None:
                raise ValueError(f"pipeline_status={status!r} requires an investigation object")

        if status in {"filtered_noise", "awaiting_review", "out_of_scope"}:
            if esc is None:
                raise ValueError(f"pipeline_status={status!r} requires an escalation object")
            if esc.triggered or esc.governance_mode != "not_triggered" or actions:
                raise ValueError(
                    f"pipeline_status={status!r} requires triggered=false, "
                    "governance_mode='not_triggered' and no proposed_actions"
                )
        elif status == "awaiting_approval":
            if esc is None or not esc.triggered or esc.governance_mode != "awaiting_user_approval":
                raise ValueError(
                    "pipeline_status='awaiting_approval' requires triggered=true and "
                    "governance_mode='awaiting_user_approval'"
                )
        elif status == "handled":
            if (esc is None or not esc.triggered
                    or esc.governance_mode not in {"auto_executed", "advisory", "denied"}
                    or not actions):
                raise ValueError(
                    "pipeline_status='handled' requires triggered=true, a governance_mode of "
                    "auto_executed/advisory/denied and at least one proposed action"
                )

        if esc is not None:
            mode = esc.governance_mode
            if mode == "awaiting_user_approval":
                if not esc.triggered or not any(
                    a.approval_status in {"pending", "approved"} for a in actions
                ):
                    raise ValueError(
                        "governance_mode='awaiting_user_approval' requires an action whose "
                        "approval_status is pending or approved"
                    )
            elif mode == "advisory":
                if not esc.triggered or not any(
                    a.approval_status == "advisory"
                    and a.execution_result.status == "not_executed" for a in actions
                ):
                    raise ValueError(
                        "governance_mode='advisory' requires an advisory, not_executed action"
                    )
            elif mode == "denied":
                if not esc.triggered or not any(
                    a.policy_verdict == "deny" and a.approval_status == "denied_by_policy"
                    and a.execution_result.status == "not_executed" for a in actions
                ):
                    raise ValueError(
                        "governance_mode='denied' requires a denied_by_policy, not_executed action"
                    )
        return self
