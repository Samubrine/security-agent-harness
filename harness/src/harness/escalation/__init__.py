"""Layer 2 & Layer 3: alert contracts, deterministic routing, governance-gated escalation,
and Tier 2 reversible containment executors (Issues #11 & #13).

Modules (see docs/design/10-three-layer-ai-pipeline.md):

* models    - `SiemAlertPayload`, `ProposedAction`, `EscalationSection`, `InvestigationResultV1`
* router    - fail-closed scope gate, 0-token deterministic Layer 1 rule router, `AlertTriageQueue`
* tiers     - fixed 4-tier action catalogue, allowlisted templates, parameter validation (`T-12`)
* engine    - `EscalationEngine`: Tier 0/1 auto-execute, Tier 2 pause for approval, Tier 3 advisory (`T-09`)
* executors - `execute_approved_action`, `rollback_action`, immutable receipts (`APR-02`/`APR-03`)
"""

from harness.escalation.engine import EscalationEngine, extract_verified_evidence_ips
from harness.escalation.executors import (
    ActionExecutionReceipt,
    ApprovalRecord,
    LocalReversibleAdapter,
    RollbackReceipt,
    execute_approved_action,
    rollback_action,
)
from harness.escalation.models import (
    ActionExecutionResult,
    AlertActor,
    AlertEvidenceContext,
    AlertRule,
    AlertSummary,
    AlertTarget,
    CrossCheckSource,
    CrossCheckView,
    EscalationSection,
    EvidenceGapView,
    InvestigationClaimView,
    InvestigationEvidenceRef,
    InvestigationFindingView,
    InvestigationIntegrity,
    InvestigationResultV1,
    InvestigationSection,
    InvestigationStats,
    ProposedAction,
    SiemAlertPayload,
)
from harness.escalation.router import (
    LAYER1_RULE_ROUTES,
    AlertTriageQueue,
    RouteDecision,
    route_alert,
)
from harness.escalation.tiers import (
    ACTION_CATALOGUE,
    ACTION_TEMPLATES,
    ALLOWLISTED_ROLLBACK_ACTIONS,
    ActionTemplate,
    ActionTierSpec,
    TemplateValidationResult,
    canonical_action_hash,
    is_tier3_action,
    tier_for_action_type,
    validate_template_parameters,
)

__all__ = [
    "ACTION_CATALOGUE",
    "ACTION_TEMPLATES",
    "ALLOWLISTED_ROLLBACK_ACTIONS",
    "ActionExecutionReceipt",
    "ActionExecutionResult",
    "ActionTemplate",
    "ActionTierSpec",
    "AlertActor",
    "AlertEvidenceContext",
    "AlertRule",
    "AlertSummary",
    "AlertTarget",
    "AlertTriageQueue",
    "ApprovalRecord",
    "CrossCheckSource",
    "CrossCheckView",
    "EscalationEngine",
    "EscalationSection",
    "EvidenceGapView",
    "InvestigationClaimView",
    "InvestigationEvidenceRef",
    "InvestigationFindingView",
    "InvestigationIntegrity",
    "InvestigationResultV1",
    "InvestigationSection",
    "InvestigationStats",
    "LAYER1_RULE_ROUTES",
    "LocalReversibleAdapter",
    "ProposedAction",
    "RollbackReceipt",
    "RouteDecision",
    "SiemAlertPayload",
    "TemplateValidationResult",
    "canonical_action_hash",
    "execute_approved_action",
    "extract_verified_evidence_ips",
    "is_tier3_action",
    "rollback_action",
    "route_alert",
    "tier_for_action_type",
    "validate_template_parameters",
]
