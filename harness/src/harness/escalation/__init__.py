"""Layer 2 & Layer 3: alert contracts, deterministic routing, and governance-gated escalation.

Modules (see docs/design/10-three-layer-ai-pipeline.md):

* models      - `SiemAlertPayload`, `ProposedAction`, `EscalationSection`, `InvestigationResultV1`
* router      - fail-closed scope gate, 0-token deterministic Layer 1 rule router, `AlertTriageQueue`
* planner     - maps validated Layer 2 findings to grounded action proposals (issue #13)
* governance  - bridges proposals to `harness.policy.engine.PolicyEngine` (issue #13)
* handler     - `IncidentEscalator`: Tier 0 auto-execute, Tier 2 await approval, Tier 3 advisory (issue #13)
"""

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

__all__ = [
    "ActionExecutionResult",
    "AlertActor",
    "AlertEvidenceContext",
    "AlertRule",
    "AlertSummary",
    "AlertTarget",
    "AlertTriageQueue",
    "CrossCheckSource",
    "CrossCheckView",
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
    "ProposedAction",
    "RouteDecision",
    "SiemAlertPayload",
    "route_alert",
]
