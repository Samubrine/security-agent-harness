"""Tests for the frozen Layer 1/2/3 Pydantic DTOs (`siem_alert_v1` and `investigation_result_v1`)."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from harness.contracts import (
    InvestigationResultV1,
    ProposedAction,
    SiemAlertPayload,
    SiemAlertV1,
)
from harness.escalation import models as escalation_models

REPO_ROOT = Path(__file__).resolve().parents[2]
EXAMPLES_DIR = REPO_ROOT / "docs" / "contracts" / "examples"


def _load_example(name: str) -> dict:
    return json.loads((EXAMPLES_DIR / name).read_text(encoding="utf-8"))


def test_modules_import_in_isolation() -> None:
    for mod in ("harness.contracts", "harness.escalation.models"):
        proc = subprocess.run(
            [sys.executable, "-c", f"import {mod}"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"failed importing {mod}: {proc.stderr}"
    assert escalation_models.SiemAlertPayload is SiemAlertV1
    assert escalation_models.InvestigationResultV1 is InvestigationResultV1
    assert escalation_models.ProposedAction is ProposedAction


def test_siem_alert_example_parses_and_round_trips() -> None:
    payload = _load_example("siem_alert_v1.sample.json")
    dto = SiemAlertPayload.model_validate(payload)
    assert dto.alert_id == "siem-20261213-0042"
    assert dto.target.host_alias == "lab-web-01"
    reloaded = SiemAlertV1.model_validate(dto.model_dump(mode="json"))
    assert reloaded == dto


@pytest.mark.parametrize(
    "filename",
    [
        "confirmed_threat_auto_handled.json",
        "confirmed_threat_awaiting_approval.json",
        "confirmed_threat_tier3_advisory.json",
        "false_positive.json",
    ],
)
def test_investigation_result_examples_parse_and_round_trip(filename: str) -> None:
    payload = _load_example(filename)
    dto = InvestigationResultV1.model_validate(payload)
    reloaded = InvestigationResultV1.model_validate(dto.model_dump(mode="json"))
    assert reloaded == dto


@pytest.mark.xfail(strict=True, reason='canonical SiemAlertPayload (harness.escalation.models) does not yet reject timezone-naive detected_at')
def test_siem_alert_rejects_naive_timestamp_and_unknown_fields() -> None:
    payload = _load_example("siem_alert_v1.sample.json")

    naive = copy.deepcopy(payload)
    naive["detected_at"] = "2026-12-13T08:15:22"
    with pytest.raises(ValidationError, match="timezone-aware"):
        SiemAlertV1.model_validate(naive)

    extra = copy.deepcopy(payload)
    extra["unexpected"] = "nope"
    with pytest.raises(ValidationError):
        SiemAlertV1.model_validate(extra)


@pytest.mark.xfail(strict=True, reason='GOV-01: canonical ProposedAction does not yet forbid allow/execution for Tier 3 actions')
def test_tier3_high_risk_action_cannot_allow_or_execute() -> None:
    payload = _load_example("confirmed_threat_tier3_advisory.json")

    bad_verdict = copy.deepcopy(payload)
    bad_verdict["escalation"]["proposed_actions"][0]["policy_verdict"] = "allow"
    with pytest.raises(ValidationError, match="policy_verdict='deny'"):
        InvestigationResultV1.model_validate(bad_verdict)

    bad_exec = copy.deepcopy(payload)
    bad_exec["escalation"]["proposed_actions"][0]["execution_result"]["status"] = "executed"
    with pytest.raises(ValidationError, match="not_executed"):
        InvestigationResultV1.model_validate(bad_exec)


@pytest.mark.xfail(strict=True, reason='canonical InvestigationResultV1 does not yet enforce pipeline_status cross-field invariants')
def test_pipeline_status_cross_field_invariants() -> None:
    fp = _load_example("false_positive.json")
    bad_fp = copy.deepcopy(fp)
    bad_fp["escalation"]["triggered"] = True
    with pytest.raises(ValidationError):
        InvestigationResultV1.model_validate(bad_fp)

    awaiting = _load_example("confirmed_threat_awaiting_approval.json")
    bad_awaiting = copy.deepcopy(awaiting)
    for action in bad_awaiting["escalation"]["proposed_actions"]:
        if action["approval_status"] == "pending":
            action["approval_status"] = "declined"
    with pytest.raises(ValidationError, match="pending"):
        InvestigationResultV1.model_validate(bad_awaiting)

    oos = copy.deepcopy(fp)
    oos["pipeline_status"] = "out_of_scope"
    with pytest.raises(ValidationError, match="investigation=None"):
        InvestigationResultV1.model_validate(oos)
