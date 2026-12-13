"""Stable import path for the frozen v1 wire contracts.

The canonical Pydantic definitions live in ``harness.escalation.models`` (Layer 2/3).
This module re-exports them so callers can depend on ``harness.contracts`` without
creating a second, drifting definition of the same schema.

* ``docs/contracts/siem_alert_v1.schema.json``          -> ``SiemAlertPayload`` (alias ``SiemAlertV1``)
* ``docs/contracts/investigation_result_v1.schema.json`` -> ``InvestigationResultV1``
"""

from __future__ import annotations

from harness.escalation.executors import (
    ActionExecutionReceipt,
    ApprovalRecord,
    RollbackReceipt,
)
from harness.escalation.models import (
    ActionExecutionResult,
    AlertSummary,
    InvestigationResultV1,
    ProposedAction,
    SiemAlertPayload,
)

SiemAlertV1 = SiemAlertPayload

__all__ = [
    "ActionExecutionReceipt",
    "ActionExecutionResult",
    "AlertSummary",
    "ApprovalRecord",
    "InvestigationResultV1",
    "ProposedAction",
    "RollbackReceipt",
    "SiemAlertPayload",
    "SiemAlertV1",
]
