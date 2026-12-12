"""Layer 3 escalation DTOs re-exported from the canonical ``harness.contracts`` module.

Keeping a single Pydantic definition in ``harness.contracts`` prevents schema drift
between Layer 1/2/3 while preserving ``harness.escalation.models`` imports described
in ``docs/design/10-three-layer-ai-pipeline.md`` section 5.1.
"""

from harness.contracts import (
    ActionExecutionResult,
    ActionExecutionStatus,
    ActionType,
    AlertSummary,
    ApprovalStatus,
    DecisionSource,
    EscalationHandlingResult,
    EscalationPriority,
    GovernanceMode,
    InvestigationResult,
    InvestigationResultV1,
    PipelineStatus,
    ProposedAction,
    SiemAlertPayload,
    SiemAlertV1,
)

__all__ = [
    "ActionExecutionResult",
    "ActionExecutionStatus",
    "ActionType",
    "AlertSummary",
    "ApprovalStatus",
    "DecisionSource",
    "EscalationHandlingResult",
    "EscalationPriority",
    "GovernanceMode",
    "InvestigationResult",
    "InvestigationResultV1",
    "PipelineStatus",
    "ProposedAction",
    "SiemAlertPayload",
    "SiemAlertV1",
]
