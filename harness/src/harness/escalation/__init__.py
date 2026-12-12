"""Layer 3: governance-gated escalation and incident handling (issue #13).

Planned modules (see docs/design/10-three-layer-ai-pipeline.md section 5):

* models      - `ProposedAction`, `EscalationHandlingResult`, `InvestigationResultV1`
* planner     - maps validated Layer 2 findings to grounded action proposals
* governance  - bridges proposals to `harness.policy.engine.PolicyEngine`
* handler     - `IncidentEscalator`: Tier 0 auto-execute, Tier 2 await approval, Tier 3 advisory
"""
