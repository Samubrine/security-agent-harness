"""Frozen cross-layer contract DTOs aligned with ``docs/contracts/*.schema.json``.

These Pydantic models define the shared wire/subprocess vocabulary across:
* Layer 1 (``harness.siem``) -> Laravel ``POST /api/v1/alerts/ingest`` (``siem_alert_v1``)
* Layer 2 + Layer 3 (``harness.escalation``) -> Laravel / UI (``investigation_result_v1``)

All models use ``extra="forbid"`` and require timezone-aware datetimes.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from harness.models import Assertion, PolicyVerdict, Risk

# --------------------------------------------------------------------------------------
# Shared vocabularies matching docs/contracts/*.schema.json
# --------------------------------------------------------------------------------------

AlertCategory = Literal[
    "authentication",
    "web_attack",
    "port_scan",
    "service_anomaly",
    "vulnerability",
    "policy_drift",
    "other",
]
AlertSeverity = Literal["info", "low", "medium", "high", "critical"]

PipelineStatus = Literal[
    "queued",
    "investigating",
    "filtered_noise",
    "out_of_scope",
    "awaiting_approval",
    "handled",
    "failed",
]

SkillName = Literal["port_scan", "log_analysis", "version_check", "entry_point"]
ProviderMode = Literal["live", "fixture", "auto"]
PlannerKind = Literal["llm", "scripted"]
InvestigationRunStatus = Literal["completed", "failed", "budget_exhausted", "denied"]
Disposition = Literal[
    "confirmed_threat",
    "suspected_threat",
    "false_positive",
    "inconclusive",
]
OverallSeverity = Literal["critical", "high", "medium", "low", "info", "none"]
ContractFindingSeverity = Literal["critical", "high", "medium", "low", "info", "unknown"]
ContractFindingStatus = Literal["confirmed", "possible"]
CrossCheckRelation = Literal["agreement", "conflict", "corroboration"]
ScopeAuthority = Literal["anchored", "self-signed"]

GovernanceMode = Literal[
    "auto_executed",
    "awaiting_user_approval",
    "advisory",
    "denied",
    "not_triggered",
]
EscalationPriority = Literal["low", "medium", "high", "critical"]
DecisionSource = Literal["llm_planner", "deterministic_policy"]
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
ActionExecutionStatus = Literal["executed", "not_executed", "skipped", "failed"]


class _StrictDto(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        validate_assignment=True,
        arbitrary_types_allowed=False,
    )


def _ensure_tz_aware(value: datetime | None, field_name: str) -> datetime | None:
    if value is not None and value.tzinfo is None:
        raise ValueError(f"{field_name} must be timezone-aware")
    return value


# --------------------------------------------------------------------------------------
# Inbound SIEM Alert Contract (siem_alert_v1.schema.json)
# --------------------------------------------------------------------------------------


class SiemAlertRule(_StrictDto):
    id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=200)
    category: AlertCategory | None = None
    severity: AlertSeverity


class SiemAlertTarget(_StrictDto):
    host_alias: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    ip: str | None = Field(default=None, max_length=64)
    service_hint: str | None = Field(default=None, max_length=64)
    port_hint: int | None = Field(default=None, ge=1, le=65535)


class SiemAlertActor(_StrictDto):
    src_ip: str | None = Field(default=None, max_length=64)
    user: str | None = Field(default=None, max_length=128)
    user_agent: str | None = Field(default=None, max_length=512)


class SiemEvidenceContext(_StrictDto):
    log_alias: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._-]{1,64}$")
    log_file: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._/-]{1,128}$")
    event_count: int | None = Field(default=None, ge=1)
    window_seconds: int | None = Field(default=None, ge=1)
    raw_excerpt: list[str] = Field(min_length=1, max_length=20)

    @field_validator("raw_excerpt")
    @classmethod
    def _validate_excerpt_lines(cls, lines: list[str]) -> list[str]:
        for idx, line in enumerate(lines):
            if len(line) > 2048:
                raise ValueError(f"raw_excerpt[{idx}] exceeds 2048 characters")
        return lines


class SiemAlertV1(_StrictDto):
    """Inbound Layer 1 SIEM alert payload (`siem_alert_v1.schema.json`)."""

    schema_version: Literal["1.0"] = "1.0"
    alert_id: str = Field(pattern=r"^[A-Za-z0-9._:-]{4,128}$")
    detected_at: datetime
    siem_source: str = Field(min_length=1, max_length=64)
    rule: SiemAlertRule
    target: SiemAlertTarget
    actor: SiemAlertActor | None = None
    evidence_context: SiemEvidenceContext
    metadata: dict[str, Any] | None = None

    @field_validator("detected_at")
    @classmethod
    def _require_tz(cls, value: datetime) -> datetime:
        _ensure_tz_aware(value, "detected_at")
        return value


SiemAlertPayload = SiemAlertV1


# --------------------------------------------------------------------------------------
# Outbound Investigation & Escalation Contract (investigation_result_v1.schema.json)
# --------------------------------------------------------------------------------------


class AlertSummary(_StrictDto):
    siem_source: str
    rule_id: str
    rule_name: str
    siem_severity: AlertSeverity
    host_alias: str
    src_ip: str | None = None
    log_file: str | None = None


class ContractClaim(_StrictDto):
    id: str
    statement: str
    assertion: Assertion
    confidence: str
    supports: list[str] = Field(min_length=1)
    caveats: list[str] = Field(default_factory=list)


class ContractEvidenceRef(_StrictDto):
    artifact_sha256: str = Field(pattern=r"^sha256:[a-f0-9]{64}$")
    provider: str
    media_type: str | None = None
    byte_start: int = Field(ge=0)
    byte_end: int = Field(ge=0)
    excerpt: str | None = Field(default=None, max_length=500)


class ContractFinding(_StrictDto):
    id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    severity: ContractFindingSeverity
    status: ContractFindingStatus
    cves: list[str]
    cpes: list[str]
    narrative: str | None = None
    claims: list[ContractClaim] = Field(min_length=1)
    evidence_refs: list[ContractEvidenceRef] = Field(min_length=1)

    @field_validator("cves")
    @classmethod
    def _validate_cves(cls, cves: list[str]) -> list[str]:
        import re

        pattern = re.compile(r"^CVE-\d{4}-\d{4,7}$")
        for cve in cves:
            if not pattern.match(cve):
                raise ValueError(f"invalid CVE identifier: {cve!r}")
        return cves


class ContractCrossCheckSource(_StrictDto):
    provider: str
    version: str | None = None


class ContractCrossCheck(_StrictDto):
    subject: str
    relation: CrossCheckRelation
    sources: list[ContractCrossCheckSource]


class ContractEvidenceGap(_StrictDto):
    id: str
    kind: str
    capability: str | None = None
    impact: str


class InvestigationStats(_StrictDto):
    steps: int = Field(ge=0)
    provider_calls: int = Field(ge=0)
    observations: int = Field(ge=0)
    findings: int = Field(ge=0)
    gaps: int = Field(ge=0)
    duration_ms: int | None = Field(default=None, ge=0)


class InvestigationIntegrity(_StrictDto):
    chain_verified: bool
    all_findings_evidenced: bool
    hallucination_checks_passed: bool
    rejected_findings_count: int = Field(ge=0)
    scope_authority: ScopeAuthority | None = None


class InvestigationResult(_StrictDto):
    run_id: str = Field(pattern=r"^run-[A-Za-z0-9T-]{4,64}$")
    skill: SkillName
    target_alias: str
    objective: str = Field(min_length=1, max_length=300)
    provider_mode: ProviderMode
    planner: PlannerKind
    planner_fallback_reason: str | None = None
    status: InvestigationRunStatus
    stop_reason: str | None = None
    disposition: Disposition
    overall_severity: OverallSeverity
    executive_summary: str = Field(min_length=1, max_length=1500)
    workspace_url: str | None = None
    findings: list[ContractFinding]
    cross_checks: list[ContractCrossCheck]
    evidence_gaps: list[ContractEvidenceGap]
    stats: InvestigationStats
    integrity: InvestigationIntegrity


class ActionExecutionResult(_StrictDto):
    status: ActionExecutionStatus
    executed_at: datetime | None
    output_summary: str | None = Field(max_length=600)
    artifact_sha256: str | None = Field(default=None, pattern=r"^sha256:[a-f0-9]{64}$")

    @field_validator("executed_at")
    @classmethod
    def _require_tz(cls, value: datetime | None) -> datetime | None:
        return _ensure_tz_aware(value, "executed_at")


class ProposedAction(_StrictDto):
    action_id: str = Field(pattern=r"^act-[A-Za-z0-9_-]{4,64}$")
    action_type: ActionType
    title: str = Field(min_length=1, max_length=200)
    target_alias: str
    parameters: dict[str, Any] | None = None
    supporting_finding_ids: list[str] = Field(min_length=1)
    rationale: str = Field(min_length=1, max_length=600)
    risk_level: Risk
    policy_verdict: PolicyVerdict
    policy_reasons: list[str]
    approval_status: ApprovalStatus
    execution_result: ActionExecutionResult

    @field_validator("supporting_finding_ids")
    @classmethod
    def _non_empty_finding_ids(cls, ids: list[str]) -> list[str]:
        for fid in ids:
            if not fid:
                raise ValueError("supporting_finding_ids entries must be non-empty")
        return ids

    @model_validator(mode="after")
    def _enforce_tier3_high_risk_invariants(self) -> Self:
        if self.risk_level == "HIGH":
            if self.policy_verdict != "deny":
                raise ValueError("HIGH risk (Tier 3) actions must have policy_verdict='deny'")
            if self.approval_status not in ("advisory", "denied_by_policy", "declined"):
                raise ValueError(
                    "HIGH risk (Tier 3) actions must have approval_status in "
                    "{'advisory', 'denied_by_policy', 'declined'}"
                )
            if self.execution_result.status != "not_executed":
                raise ValueError("HIGH risk (Tier 3) actions must have execution_result.status='not_executed'")
        return self


class EscalationHandlingResult(_StrictDto):
    triggered: bool
    governance_mode: GovernanceMode
    priority: EscalationPriority | None
    summary: str = Field(min_length=1, max_length=1000)
    decision_source: DecisionSource | None = None
    model_id: str | None = None
    proposed_actions: list[ProposedAction]

    @model_validator(mode="after")
    def _enforce_governance_mode_invariants(self) -> Self:
        if self.governance_mode == "awaiting_user_approval":
            if not self.triggered:
                raise ValueError("awaiting_user_approval requires triggered=True")
            if not any(a.approval_status in ("pending", "approved") for a in self.proposed_actions):
                raise ValueError(
                    "awaiting_user_approval requires at least one proposed action with "
                    "approval_status in {'pending', 'approved'}"
                )
        elif self.governance_mode == "advisory":
            if not self.triggered:
                raise ValueError("advisory requires triggered=True")
            if not any(
                a.approval_status == "advisory" and a.execution_result.status == "not_executed"
                for a in self.proposed_actions
            ):
                raise ValueError(
                    "advisory requires at least one proposed action with "
                    "approval_status='advisory' and execution_result.status='not_executed'"
                )
        elif self.governance_mode == "denied":
            if not self.triggered:
                raise ValueError("denied requires triggered=True")
            if not any(
                a.policy_verdict == "deny"
                and a.approval_status == "denied_by_policy"
                and a.execution_result.status == "not_executed"
                for a in self.proposed_actions
            ):
                raise ValueError(
                    "denied requires at least one proposed action with policy_verdict='deny', "
                    "approval_status='denied_by_policy', and execution_result.status='not_executed'"
                )
        return self


class InvestigationResultV1(_StrictDto):
    """Outbound Layer 2 + Layer 3 payload (`investigation_result_v1.schema.json`)."""

    schema_version: Literal["1.0"] = "1.0"
    alert_id: str = Field(pattern=r"^[A-Za-z0-9._:-]{4,128}$")
    detected_at: datetime
    processed_at: datetime
    pipeline_status: PipelineStatus
    alert_summary: AlertSummary
    investigation: InvestigationResult | None
    escalation: EscalationHandlingResult | None
    error: str | None = None

    @field_validator("detected_at", "processed_at")
    @classmethod
    def _require_tz(cls, value: datetime) -> datetime:
        _ensure_tz_aware(value, "timestamp")
        return value

    @model_validator(mode="after")
    def _enforce_pipeline_status_invariants(self) -> Self:
        if self.pipeline_status == "filtered_noise":
            if self.investigation is None or self.escalation is None:
                raise ValueError("filtered_noise requires both investigation and escalation objects")
            if self.escalation.triggered or self.escalation.governance_mode != "not_triggered":
                raise ValueError("filtered_noise requires escalation.triggered=False and governance_mode='not_triggered'")
            if self.escalation.proposed_actions:
                raise ValueError("filtered_noise requires empty escalation.proposed_actions")
        elif self.pipeline_status == "awaiting_approval":
            if self.investigation is None or self.escalation is None:
                raise ValueError("awaiting_approval requires both investigation and escalation objects")
            if self.escalation.governance_mode != "awaiting_user_approval":
                raise ValueError("awaiting_approval requires escalation.governance_mode='awaiting_user_approval'")
        elif self.pipeline_status == "handled":
            if self.investigation is None or self.escalation is None:
                raise ValueError("handled requires both investigation and escalation objects")
            if not self.escalation.triggered:
                raise ValueError("handled requires escalation.triggered=True")
            if self.escalation.governance_mode not in ("auto_executed", "advisory", "denied"):
                raise ValueError(
                    "handled requires escalation.governance_mode in {'auto_executed', 'advisory', 'denied'}"
                )
            if not self.escalation.proposed_actions:
                raise ValueError("handled requires at least one proposed action")
        elif self.pipeline_status == "out_of_scope":
            if self.investigation is not None:
                raise ValueError("out_of_scope requires investigation=None")
            if self.escalation is None or self.escalation.triggered or self.escalation.governance_mode != "not_triggered":
                raise ValueError("out_of_scope requires escalation.triggered=False and governance_mode='not_triggered'")
            if self.escalation.proposed_actions:
                raise ValueError("out_of_scope requires empty escalation.proposed_actions")
        return self


__all__ = [
    "ActionExecutionResult",
    "ActionExecutionStatus",
    "ActionType",
    "AlertCategory",
    "AlertSeverity",
    "AlertSummary",
    "ApprovalStatus",
    "ContractClaim",
    "ContractCrossCheck",
    "ContractCrossCheckSource",
    "ContractEvidenceGap",
    "ContractEvidenceRef",
    "ContractFinding",
    "ContractFindingSeverity",
    "ContractFindingStatus",
    "CrossCheckRelation",
    "DecisionSource",
    "Disposition",
    "EscalationHandlingResult",
    "EscalationPriority",
    "GovernanceMode",
    "InvestigationIntegrity",
    "InvestigationResult",
    "InvestigationResultV1",
    "InvestigationRunStatus",
    "InvestigationStats",
    "OverallSeverity",
    "PipelineStatus",
    "PlannerKind",
    "ProposedAction",
    "ProviderMode",
    "ScopeAuthority",
    "SiemAlertActor",
    "SiemAlertPayload",
    "SiemAlertRule",
    "SiemAlertTarget",
    "SiemAlertV1",
    "SiemEvidenceContext",
    "SkillName",
]
