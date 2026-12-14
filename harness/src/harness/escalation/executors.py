"""Tier 2 reversible containment executors, rollback handler, and immutable receipts
(D30, GOV-01..06, APR-01..04, T-09, T-12, Issue #13).

Enforced execution invariants:
  1. Ed25519 signed scope is verified fail-closed before anything executes; out-of-scope targets fail.
  2. Tier 3 actions (`harden_service_config`, `isolate_host`, risk_level="HIGH") are HARD-REFUSED
     with `policy_verdict="deny"` (`T-09`) even if an approval record claims approval.
  3. Only Tier 2 allowlisted templates execute via `execute_approved_action` — never raw shell
     strings (`shell=False`, zero `docker exec`).
  4. Owner approval must be `decision="approved"`, `password_confirmed=True`, unexpired (`APR-03`),
     and match `SHA-256(action_type + target_alias + template_id + canonical params)` (`APR-02`).
  5. Every executed Tier 2 action emits an immutable `ActionExecutionReceipt` carrying rollback
     metadata and `rollback_due_at`, reversible via `rollback_action`.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Collection, Literal, Mapping, Protocol

from pydantic import BaseModel, ConfigDict, Field

from harness.errors import ScopeError
from harness.escalation.models import ProposedAction
from harness.escalation.tiers import (
    ACTION_TEMPLATES,
    ALLOWLISTED_ROLLBACK_ACTIONS,
    APPROVAL_VALIDITY_SECONDS,
    DEFAULT_OWNER_ALLOWLIST_IPS,
    DEFAULT_ROLLBACK_TTL_SECONDS,
    MIN_ROLLBACK_TTL_SECONDS,
    canonical_action_hash,
    is_tier3_action,
    tier_for_action_type,
    validate_template_parameters,
    _has_shell_metacharacters,
)
from harness.memory.lock import file_lock
from harness.policy.scope import load_scope
from harness.util import atomic_write_json, canonical_json, clamp_text, iso, new_id, read_json, sha256_text, utcnow


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)


class ApprovalRecord(_StrictModel):
    """Owner approval artifact bound to one Tier 2 ProposedAction (APR-01..04)."""

    approval_id: str = Field(min_length=4, max_length=64)
    action_id: str = Field(pattern=r"^act-[A-Za-z0-9_-]{4,64}$")
    alert_id: str = Field(min_length=4, max_length=128)
    approved_by: str = Field(min_length=1, max_length=128)
    decision: Literal["approved", "declined", "expired"]
    args_sha256: str = Field(pattern=r"^sha256:[a-f0-9]{64}$")
    decided_at: datetime
    expires_at: datetime
    password_confirmed: bool
    approval_hmac: str | None = Field(default=None, pattern=r"^hmac-sha256:[a-f0-9]{64}$")


def compute_approval_hmac(approval: ApprovalRecord | Mapping[str, Any], secret: str) -> str:
    """Compute canonical HMAC-SHA256 over ApprovalRecord fields excluding `approval_hmac` (#49 H-01)."""
    if isinstance(approval, ApprovalRecord):
        raw = approval.model_dump(mode="json", exclude={"approval_hmac"})
    else:
        raw = {k: v for k, v in approval.items() if k != "approval_hmac"}
    digest = hmac.new(secret.encode("utf-8"), canonical_json(raw).encode("utf-8"), hashlib.sha256).hexdigest()
    return f"hmac-sha256:{digest}"


def receipt_digest(receipt: ActionExecutionReceipt | RollbackReceipt) -> str:
    """SHA-256 over the receipt's canonical JSON form, excluding the digest field itself."""
    body = receipt.model_dump(mode="json", exclude={"receipt_sha256"})
    return f"sha256:{sha256_text(canonical_json(body))}"


def _verify_receipt_sha256(receipt: ActionExecutionReceipt) -> bool:
    """Verify immutable SHA-256 integrity of an ActionExecutionReceipt before rollback (#49 H-01)."""
    return hmac.compare_digest(receipt_digest(receipt), receipt.receipt_sha256)


def _consume_ledger_id(state_dir: Path, filename: str, item_id: str) -> bool:
    """Atomically record a single-use approval_id or receipt_id in `state_dir`; return False on replay (#49 H-02)."""
    state_dir.mkdir(parents=True, exist_ok=True)
    ledger_path = state_dir / filename
    lock_path = state_dir / f".{filename}.lock"
    with file_lock(lock_path):
        entries: dict[str, str] = {}
        if ledger_path.is_file():
            loaded = read_json(ledger_path)
            if isinstance(loaded, dict):
                entries = {str(k): str(v) for k, v in loaded.items()}
        if item_id in entries:
            return False
        entries[item_id] = iso(utcnow())
        atomic_write_json(ledger_path, entries)
        return True


class ActionExecutionReceipt(_StrictModel):
    """Immutable audit receipt produced by `execute_approved_action`."""

    schema_version: Literal["1.0"] = "1.0"
    receipt_id: str = Field(pattern=r"^rcpt-[A-Za-z0-9_-]{4,64}$")
    action_id: str
    alert_id: str
    action_type: str
    template_id: str
    tier: int
    target_alias: str
    status: Literal["executed", "denied", "expired", "failed"]
    policy_verdict: Literal["allow", "deny"]
    policy_reasons: list[str]
    executed_at: datetime | None = None
    ttl_seconds: int | None = None
    rollback_due_at: datetime | None = None
    rollback_action: str | None = None
    rollback_params: dict[str, Any] = Field(default_factory=dict)
    args_sha256: str | None = None
    approval_id: str | None = None
    dry_run: bool = True
    adapter: str = "local_reversible"
    command_preview: list[str] = Field(default_factory=list)
    output_summary: str = Field(max_length=600)
    receipt_sha256: str = Field(pattern=r"^sha256:[a-f0-9]{64}$")


class RollbackReceipt(_StrictModel):
    """Immutable audit receipt produced by `rollback_action`."""

    schema_version: Literal["1.0"] = "1.0"
    rollback_id: str = Field(pattern=r"^rbk-[A-Za-z0-9_-]{4,64}$")
    receipt_id: str
    action_id: str
    target_alias: str
    rollback_action: str
    rollback_params: dict[str, Any] = Field(default_factory=dict)
    status: Literal["rolled_back", "denied", "failed"]
    policy_verdict: Literal["allow", "deny"]
    policy_reasons: list[str]
    rolled_back_at: datetime | None = None
    dry_run: bool = True
    adapter: str = "local_reversible"
    command_preview: list[str] = Field(default_factory=list)
    output_summary: str = Field(max_length=600)
    receipt_sha256: str = Field(pattern=r"^sha256:[a-f0-9]{64}$")


class ContainmentAdapter(Protocol):
    """Pluggable adapter interface for bounded Tier 2 execution and rollback (zero shell)."""

    name: str

    def apply(
        self,
        *,
        template_id: str,
        target_alias: str,
        params: Mapping[str, Any],
        dry_run: bool,
    ) -> tuple[list[str], str]:
        ...

    def rollback(
        self,
        *,
        rollback_action: str,
        target_alias: str,
        rollback_params: Mapping[str, Any],
        dry_run: bool,
    ) -> tuple[list[str], str]:
        ...


class LocalReversibleAdapter:
    """Safe bounded local/lab adapter producing deterministic argv previews (zero shell=True).

    When ``state_dir`` is provided and ``dry_run=False``, records active containment markers in
    ``state_dir/<action_marker>.json`` and removes them on rollback so integration tests and lab
    runs have deterministic, reversible state without modifying the host firewall.
    """

    name: str = "local_reversible"

    def __init__(self, state_dir: Path | None = None) -> None:
        self.state_dir = Path(state_dir) if state_dir is not None else None

    @staticmethod
    def _nft_set(proto: str, ip: Any) -> str:
        """``blocked_<proto>_v6`` for an IPv6 element, ``blocked_<proto>_v4`` otherwise."""
        try:
            family = "v6" if ipaddress.ip_address(str(ip)).version == 6 else "v4"
        except ValueError:
            family = "v4"
        return f"blocked_{proto}_{family}"

    @staticmethod
    def build_apply_argv(template_id: str, target_alias: str, params: Mapping[str, Any]) -> list[str]:
        if template_id == "block_ip_nftables":
            proto = str(params.get("protocol", "tcp")).lower()
            return [
                "nft",
                "add",
                "element",
                "inet",
                "aegis_guard",
                LocalReversibleAdapter._nft_set(proto, params["src_ip"]),
                "{",
                f"{params['src_ip']}",
                "timeout",
                f"{int(params['ttl_seconds'])}s",
                "}",
            ]
        if template_id == "block_ip_waf":
            return [
                "aegis-waf-ctl",
                "deny-ip",
                "--target",
                target_alias,
                "--src-ip",
                str(params["src_ip"]),
                "--ttl",
                str(int(params["ttl_seconds"])),
            ]
        if template_id == "rate_limit_route":
            return [
                "aegis-waf-ctl",
                "rate-limit",
                "--target",
                target_alias,
                "--src-ip",
                str(params["src_ip"]),
                "--route",
                str(params["route"]),
                "--rpm",
                str(int(params["requests_per_minute"])),
                "--ttl",
                str(int(params["ttl_seconds"])),
            ]
        if template_id == "revoke_session":
            return [
                "aegis-session-ctl",
                "revoke",
                "--target",
                target_alias,
                "--user",
                str(params["username"]),
                "--ttl",
                str(int(params["ttl_seconds"])),
            ]
        if template_id == "disable_compromised_account":
            return [
                "aegis-account-ctl",
                "lock-temp",
                "--target",
                target_alias,
                "--user",
                str(params["username"]),
                "--ttl",
                str(int(params["ttl_seconds"])),
            ]
        if template_id == "isolate_container":
            return [
                "docker",
                "network",
                "disconnect",
                str(params.get("network_name", "labnet")),
                str(params["container_alias"]),
            ]
        if template_id == "stop_lab_service":
            return ["docker", "stop", "--time", "10", str(params["service_name"])]
        raise ValueError(f"unsupported Tier 2 template_id {template_id!r}")

    @staticmethod
    def build_rollback_argv(
        rollback_action: str, target_alias: str, rollback_params: Mapping[str, Any]
    ) -> list[str]:
        if rollback_action == "unblock_ip_nftables":
            proto = str(rollback_params.get("protocol", "tcp")).lower()
            return [
                "nft",
                "delete",
                "element",
                "inet",
                "aegis_guard",
                LocalReversibleAdapter._nft_set(proto, rollback_params["src_ip"]),
                "{",
                f"{rollback_params['src_ip']}",
                "}",
            ]
        if rollback_action == "unblock_ip_waf":
            return [
                "aegis-waf-ctl",
                "allow-ip",
                "--target",
                target_alias,
                "--src-ip",
                str(rollback_params["src_ip"]),
            ]
        if rollback_action == "remove_rate_limit_route":
            return [
                "aegis-waf-ctl",
                "clear-rate-limit",
                "--target",
                target_alias,
                "--src-ip",
                str(rollback_params["src_ip"]),
                "--route",
                str(rollback_params["route"]),
            ]
        if rollback_action == "restore_session_eligibility":
            return [
                "aegis-session-ctl",
                "restore",
                "--target",
                target_alias,
                "--user",
                str(rollback_params["username"]),
            ]
        if rollback_action == "reenable_account":
            return [
                "aegis-account-ctl",
                "unlock",
                "--target",
                target_alias,
                "--user",
                str(rollback_params["username"]),
            ]
        if rollback_action == "reconnect_container":
            return [
                "docker",
                "network",
                "connect",
                str(rollback_params.get("network_name", "labnet")),
                str(rollback_params["container_alias"]),
            ]
        if rollback_action == "start_lab_service":
            return ["docker", "start", str(rollback_params["service_name"])]
        raise ValueError(f"unsupported rollback action {rollback_action!r}")

    @staticmethod
    def _marker_key(
        *,
        rollback_action: str,
        target_alias: str,
        rollback_params: Mapping[str, Any],
    ) -> str:
        """Deterministic marker key shared by `apply()` and `rollback()`."""
        payload = {
            "rollback_action": rollback_action,
            "target_alias": target_alias,
            "rollback_params": dict(rollback_params),
        }
        return sha256_text(canonical_json(payload))[:16]

    def apply(
        self,
        *,
        template_id: str,
        target_alias: str,
        params: Mapping[str, Any],
        dry_run: bool,
    ) -> tuple[list[str], str]:
        argv = self.build_apply_argv(template_id, target_alias, params)
        mode_tag = "dry-run" if dry_run else "applied"
        if not dry_run and self.state_dir is not None:
            from harness.escalation.engine import _build_rollback_params

            self.state_dir.mkdir(parents=True, exist_ok=True)
            template = ACTION_TEMPLATES.get(template_id)
            rb_action = template.rollback_action if template and template.rollback_action else template_id
            rb_params = _build_rollback_params(template_id, target_alias, params)
            marker_key = self._marker_key(
                rollback_action=rb_action,
                target_alias=target_alias,
                rollback_params=rb_params,
            )
            atomic_write_json(
                self.state_dir / f"active-{marker_key}.json",
                {
                    "status": "active",
                    "marker_key": marker_key,
                    "template_id": template_id,
                    "rollback_action": rb_action,
                    "rollback_params": rb_params,
                    "target_alias": target_alias,
                    "params": dict(params),
                    "argv": argv,
                    "applied_at": iso(utcnow()),
                },
            )
        summary = (
            f"Tier 2 containment {template_id} ({mode_tag}) on {target_alias} "
            f"with TTL {int(params['ttl_seconds'])}s."
        )
        return argv, summary

    def rollback(
        self,
        *,
        rollback_action: str,
        target_alias: str,
        rollback_params: Mapping[str, Any],
        dry_run: bool,
    ) -> tuple[list[str], str]:
        argv = self.build_rollback_argv(rollback_action, target_alias, rollback_params)
        mode_tag = "dry-run" if dry_run else "reversed"
        if not dry_run and self.state_dir is not None:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            when = utcnow()
            marker_key = self._marker_key(
                rollback_action=rollback_action,
                target_alias=target_alias,
                rollback_params=rollback_params,
            )
            removed_markers: list[str] = []
            exact_marker = self.state_dir / f"active-{marker_key}.json"
            if exact_marker.is_file():
                exact_marker.unlink()
                removed_markers.append(exact_marker.name)
            else:
                for candidate in sorted(self.state_dir.glob("active-*.json")):
                    try:
                        data = read_json(candidate)
                    except Exception:  # noqa: BLE001
                        continue
                    if (
                        isinstance(data, dict)
                        and data.get("target_alias") == target_alias
                        and data.get("rollback_action") == rollback_action
                        and data.get("rollback_params") == dict(rollback_params)
                    ):
                        candidate.unlink()
                        removed_markers.append(candidate.name)

            ts_slug = when.strftime("%Y%m%dT%H%M%SZ")
            atomic_write_json(
                self.state_dir / f"rollback-{marker_key}-{ts_slug}-{new_id('', 3)[1:]}.json",
                {
                    "status": "rolled_back",
                    "marker_key": marker_key,
                    "rollback_action": rollback_action,
                    "target_alias": target_alias,
                    "rollback_params": dict(rollback_params),
                    "argv": argv,
                    "rolled_back_at": iso(when),
                    "removed_active_markers": removed_markers,
                },
            )
        summary = f"Tier 2 rollback {rollback_action} ({mode_tag}) completed for {target_alias}."
        return argv, summary


_PLACEHOLDER_DIGEST = "sha256:" + "0" * 64


def _finalize_receipt(fields: dict[str, Any]) -> ActionExecutionReceipt:
    receipt = ActionExecutionReceipt(**fields, receipt_sha256=_PLACEHOLDER_DIGEST)
    return receipt.model_copy(update={"receipt_sha256": receipt_digest(receipt)})


def _finalize_rollback_receipt(fields: dict[str, Any]) -> RollbackReceipt:
    receipt = RollbackReceipt(**fields, receipt_sha256=_PLACEHOLDER_DIGEST)
    return receipt.model_copy(update={"receipt_sha256": receipt_digest(receipt)})


def _parse_iso_dt(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(raw)
    except ValueError:
        return None


def execute_approved_action(
    action: ProposedAction,
    approval: ApprovalRecord,
    *,
    scope_path: Path,
    public_key_path: Path | None = None,
    dev_embedded_key: bool = False,
    evidence_ips: Collection[str] | None = None,
    owner_allowlist: Collection[str] | None = None,
    dry_run: bool = True,
    adapter: ContainmentAdapter | None = None,
    approval_hmac_secret: str | None = None,
    allow_unsigned_approval_dev: bool = False,
    now: datetime | None = None,
) -> ActionExecutionReceipt:
    """Verify scope, tier, approval binding, TTL, and template allowlist before executing Tier 2."""
    when = now or utcnow()
    receipt_id = f"rcpt-{new_id('', 5)[1:]}"
    template_id = str(action.parameters.get("template_id") or "")
    tier_spec = tier_for_action_type(action.action_type)
    tier_num = tier_spec.tier if tier_spec is not None else 3
    exec_adapter: ContainmentAdapter = adapter or LocalReversibleAdapter()

    def _reject(
        status: Literal["denied", "expired", "failed"],
        reasons: list[str],
        summary: str,
    ) -> ActionExecutionReceipt:
        return _finalize_receipt(
            {
                "schema_version": "1.0",
                "receipt_id": receipt_id,
                "action_id": action.action_id,
                "alert_id": approval.alert_id,
                "action_type": action.action_type,
                "template_id": template_id or "unknown",
                "tier": tier_num,
                "target_alias": action.target_alias,
                "status": status,
                "policy_verdict": "deny",
                "policy_reasons": reasons,
                "executed_at": None,
                "ttl_seconds": None,
                "rollback_due_at": None,
                "rollback_action": None,
                "rollback_params": {},
                "args_sha256": approval.args_sha256,
                "approval_id": approval.approval_id,
                "dry_run": dry_run,
                "adapter": exec_adapter.name,
                "command_preview": [],
                "output_summary": clamp_text(summary, 600),
            }
        )

    # Gate 1 — Hard-refuse Tier 3 ALWAYS (T-09 / GOV-01), even before approval checks.
    if action.risk_level == "HIGH" or tier_num == 3 or is_tier3_action(action.action_type, template_id):
        return _reject(
            "denied",
            ["tier3_no_execution_path", "tier3_execution_refused"],
            "Hard-refused (T-09): Tier 3 host-wide OS changes have no system execution path and remain advisory only.",
        )

    if tier_num != 2:
        return _reject(
            "denied",
            ["not_tier2_action"],
            f"execute-action only executes Tier 2 reversible containment actions (got tier={tier_num}).",
        )

    # Gate 2 — Fail-closed Ed25519 signed scope verification (SVC-02).
    if public_key_path is None and not dev_embedded_key:
        return _reject(
            "denied",
            ["scope_trust_anchor_missing"],
            "Refusing execution without an Ed25519 --public-key trust anchor (SVC-02).",
        )
    try:
        scope = load_scope(
            scope_path,
            public_key_path=public_key_path,
            dev_embedded_key=dev_embedded_key,
            now=when,
        )
    except ScopeError as exc:
        return _reject("denied", ["scope_verification_failed"], f"Signed scope verification failed: {exc}")

    if action.target_alias not in scope.aliases:
        return _reject(
            "denied",
            ["target_out_of_scope"],
            f"Target alias {action.target_alias!r} is outside signed scope {scope.scope_id!r}.",
        )

    # Gate 3 — Owner approval decision, password confirmation, HMAC, and TTL expiry (APR-01..03, #49).
    if approval.action_id != action.action_id:
        return _reject("denied", ["approval_action_id_mismatch"], "Approval record action_id does not match action.")
    if approval.decision != "approved":
        return _reject("denied", ["approval_not_granted"], f"Approval decision is {approval.decision!r}, not 'approved'.")
    if not approval.password_confirmed:
        return _reject("denied", ["password_reconfirmation_required"], "Owner password re-confirmation is required (AUTHN-07).")

    if approval.decided_at.tzinfo is None or approval.expires_at.tzinfo is None:
        return _reject(
            "denied",
            ["approval_naive_timestamp"],
            "Approval decided_at and expires_at must be timezone-aware timestamps (#49 H-01).",
        )

    hmac_secret = (
        approval_hmac_secret
        if approval_hmac_secret is not None
        else (os.environ.get("HARNESS_APPROVAL_HMAC_SECRET") or None)
    )
    if hmac_secret:
        expected_hmac = compute_approval_hmac(approval, hmac_secret)
        if not approval.approval_hmac or not hmac.compare_digest(expected_hmac, approval.approval_hmac):
            return _reject(
                "denied",
                ["approval_hmac_invalid"],
                "Approval record HMAC signature is missing or invalid (#49 H-01).",
            )
    elif (not dry_run and not allow_unsigned_approval_dev) or approval.approval_hmac is not None:
        return _reject(
            "denied",
            ["approval_hmac_secret_missing"],
            "Refusing Tier 2 execution without HARNESS_APPROVAL_HMAC_SECRET (#49 H-01).",
        )

    if approval.decided_at > when + timedelta(seconds=5):
        return _reject(
            "denied",
            ["approval_decided_in_future"],
            "Approval decided_at cannot be in the future (#49 H-01).",
        )
    if approval.expires_at <= approval.decided_at:
        return _reject(
            "denied",
            ["approval_invalid_window"],
            "Approval expires_at must be strictly after decided_at (APR-03).",
        )
    if (approval.expires_at - approval.decided_at).total_seconds() > APPROVAL_VALIDITY_SECONDS:
        return _reject(
            "denied",
            ["approval_ttl_exceeds_maximum"],
            f"Approval validity window exceeds maximum {APPROVAL_VALIDITY_SECONDS}s (APR-03).",
        )
    if when > approval.expires_at or (when - approval.decided_at).total_seconds() > APPROVAL_VALIDITY_SECONDS:
        return _reject(
            "expired",
            ["approval_expired"],
            f"Approval {approval.approval_id} expired at {iso(approval.expires_at)} (APR-03).",
        )
    action_expires = _parse_iso_dt(action.parameters.get("expires_at"))
    if action_expires is None or action_expires.tzinfo is None:
        return _reject(
            "denied",
            ["action_proposal_expiry_missing"],
            f"Proposed action {action.action_id} is missing a timezone-aware expires_at timestamp (#49 H-01).",
        )
    if when > action_expires:
        return _reject(
            "expired",
            ["action_proposal_expired"],
            f"Proposed action {action.action_id} expired at {iso(action_expires)}.",
        )

    # Gate 4 — Allowlisted template & strict parameter validation (T-12 / GOV-04).
    validation = validate_template_parameters(
        template_id=template_id,
        action_type=action.action_type,
        target_alias=action.target_alias,
        parameters=action.parameters,
        scope=scope,
        # GOV-04: an omitted evidence set means "no verified evidence", never "skip the check".
        evidence_ips=evidence_ips if evidence_ips is not None else (),
        owner_allowlist=owner_allowlist or DEFAULT_OWNER_ALLOWLIST_IPS,
    )
    if not validation.valid or validation.template is None:
        return _reject(
            "denied",
            ["template_validation_failed", *validation.reasons],
            f"Template validation failed (T-12): {', '.join(validation.reasons)}.",
        )

    # Gate 5 — APR-02 SHA-256 argument binding check (constant-time comparison).
    expected_hash = canonical_action_hash(
        action_type=action.action_type,
        target_alias=action.target_alias,
        template_id=validation.template.template_id,
        params=validation.canonical_params,
    )
    if not hmac.compare_digest(expected_hash, approval.args_sha256):
        return _reject(
            "denied",
            ["approval_args_hash_mismatch"],
            "Action arguments changed after approval (APR-02 SHA-256 mismatch).",
        )

    ttl_seconds = int(validation.canonical_params.get("ttl_seconds") or DEFAULT_ROLLBACK_TTL_SECONDS)
    rollback_act = validation.template.rollback_action
    # Always recompute rollback_params from validated template params rather than trusting caller payload (#49 H-01).
    from harness.escalation.engine import _build_rollback_params

    rollback_params = _build_rollback_params(
        validation.template.template_id, action.target_alias, validation.canonical_params
    )

    if not dry_run and isinstance(exec_adapter, LocalReversibleAdapter) and exec_adapter.state_dir is None:
        return _reject(
            "denied",
            ["state_dir_required_for_live_execution"],
            "Refusing --no-dry-run execution without --state-dir (#49 H-05).",
        )

    if not dry_run and isinstance(exec_adapter, LocalReversibleAdapter) and exec_adapter.state_dir is not None:
        if not _consume_ledger_id(exec_adapter.state_dir, "consumed_approvals.json", approval.approval_id):
            return _reject(
                "denied",
                ["approval_already_consumed"],
                f"Approval {approval.approval_id} has already been consumed (#49 H-02).",
            )

    try:
        argv, output_summary = exec_adapter.apply(
            template_id=validation.template.template_id,
            target_alias=action.target_alias,
            params=validation.canonical_params,
            dry_run=dry_run,
        )
    except Exception as exc:  # noqa: BLE001
        return _reject("failed", ["adapter_execution_error"], f"Tier 2 adapter failed: {exc}")

    return _finalize_receipt(
        {
            "schema_version": "1.0",
            "receipt_id": receipt_id,
            "action_id": action.action_id,
            "alert_id": approval.alert_id,
            "action_type": action.action_type,
            "template_id": validation.template.template_id,
            "tier": 2,
            "target_alias": action.target_alias,
            "status": "executed",
            "policy_verdict": "allow",
            "policy_reasons": ["tier2_approved_by_owner", "args_sha256_verified", "template_allowlisted"],
            "executed_at": iso(when),
            "ttl_seconds": ttl_seconds,
            "rollback_due_at": iso(when + timedelta(seconds=ttl_seconds)),
            "rollback_action": rollback_act,
            "rollback_params": rollback_params,
            "args_sha256": expected_hash,
            "approval_id": approval.approval_id,
            "dry_run": dry_run,
            "adapter": exec_adapter.name,
            "command_preview": argv,
            "output_summary": clamp_text(output_summary, 600),
        }
    )


_ROLLBACK_PARAM_FILLERS: dict[str, Any] = {"ttl_seconds": MIN_ROLLBACK_TTL_SECONDS, "requests_per_minute": 1}


def _revalidate_rollback_params(receipt: ActionExecutionReceipt, template: Any, scope: Any) -> list[str]:
    """Re-run the template's own parameter validation over a receipt's ``rollback_params``."""
    params = dict(receipt.rollback_params)
    if params.pop("target_alias", receipt.target_alias) != receipt.target_alias:
        return ["rollback_target_alias_mismatch"]
    for key in template.required_params:
        if key not in params and key in _ROLLBACK_PARAM_FILLERS:
            params[key] = _ROLLBACK_PARAM_FILLERS[key]
    result = validate_template_parameters(
        template_id=template.template_id,
        action_type=template.action_type,
        target_alias=receipt.target_alias,
        parameters=params,
        scope=scope,
        evidence_ips=None,
        owner_allowlist=DEFAULT_OWNER_ALLOWLIST_IPS,
    )
    return list(result.reasons)


def rollback_action(
    receipt: ActionExecutionReceipt,
    *,
    scope_path: Path,
    public_key_path: Path | None = None,
    dev_embedded_key: bool = False,
    dry_run: bool = True,
    adapter: ContainmentAdapter | None = None,
    now: datetime | None = None,
) -> RollbackReceipt:
    """Reverse a previously executed Tier 2 action using its immutable receipt metadata."""
    when = now or utcnow()
    rollback_id = f"rbk-{new_id('', 5)[1:]}"
    exec_adapter: ContainmentAdapter = adapter or LocalReversibleAdapter()
    rb_action = receipt.rollback_action or ""

    def _reject(status: Literal["denied", "failed"], reasons: list[str], summary: str) -> RollbackReceipt:
        return _finalize_rollback_receipt(
            {
                "schema_version": "1.0",
                "rollback_id": rollback_id,
                "receipt_id": receipt.receipt_id,
                "action_id": receipt.action_id,
                "target_alias": receipt.target_alias,
                "rollback_action": rb_action or "none",
                "rollback_params": dict(receipt.rollback_params),
                "status": status,
                "policy_verdict": "deny",
                "policy_reasons": reasons,
                "rolled_back_at": None,
                "dry_run": dry_run,
                "adapter": exec_adapter.name,
                "command_preview": [],
                "output_summary": clamp_text(summary, 600),
            }
        )

    if receipt.tier != 2 or receipt.status != "executed":
        return _reject(
            "denied",
            ["receipt_not_reversible"],
            f"Only executed Tier 2 receipts can be rolled back (tier={receipt.tier}, status={receipt.status}).",
        )
    if not _verify_receipt_sha256(receipt):
        return _reject(
            "denied",
            ["receipt_integrity_mismatch"],
            "ActionExecutionReceipt SHA-256 verification failed; refusing tampered receipt (#49 H-01).",
        )
    template = ACTION_TEMPLATES.get(receipt.template_id)
    if template is None or template.rollback_action != rb_action:
        return _reject(
            "denied",
            ["rollback_action_template_mismatch"],
            f"Rollback action {rb_action!r} does not belong to template {receipt.template_id!r}.",
        )
    if rb_action not in ALLOWLISTED_ROLLBACK_ACTIONS:
        return _reject(
            "denied",
            ["unknown_rollback_action"],
            f"Rollback action {rb_action!r} is not on the allowlist.",
        )
    if _has_shell_metacharacters(receipt.rollback_params):
        return _reject(
            "denied",
            ["shell_metacharacter_rejected"],
            "Rollback parameters contain forbidden shell metacharacters.",
        )

    if public_key_path is None and not dev_embedded_key:
        return _reject(
            "denied",
            ["scope_trust_anchor_missing"],
            "Refusing rollback without an Ed25519 --public-key trust anchor (SVC-02).",
        )
    try:
        scope = load_scope(
            scope_path,
            public_key_path=public_key_path,
            dev_embedded_key=dev_embedded_key,
            now=when,
        )
    except ScopeError as exc:
        return _reject("denied", ["scope_verification_failed"], f"Signed scope verification failed: {exc}")

    if receipt.target_alias not in scope.aliases:
        return _reject(
            "denied",
            ["target_out_of_scope"],
            f"Rollback target {receipt.target_alias!r} is outside signed scope {scope.scope_id!r}.",
        )

    problems = _revalidate_rollback_params(receipt, template, scope)
    if problems:
        return _reject(
            "denied",
            ["rollback_params_invalid", *problems],
            f"Rollback parameters failed re-validation: {', '.join(problems)}.",
        )

    if not dry_run and isinstance(exec_adapter, LocalReversibleAdapter) and exec_adapter.state_dir is None:
        return _reject(
            "denied",
            ["state_dir_required_for_live_execution"],
            "Refusing --no-dry-run rollback without --state-dir (#49 H-05).",
        )

    if not dry_run and isinstance(exec_adapter, LocalReversibleAdapter) and exec_adapter.state_dir is not None:
        if not _consume_ledger_id(exec_adapter.state_dir, "rolled_back_receipts.json", receipt.receipt_id):
            return _reject(
                "denied",
                ["receipt_already_rolled_back"],
                f"Receipt {receipt.receipt_id} has already been rolled back (#49 H-02).",
            )

    try:
        argv, output_summary = exec_adapter.rollback(
            rollback_action=rb_action,
            target_alias=receipt.target_alias,
            rollback_params=receipt.rollback_params,
            dry_run=dry_run,
        )
    except Exception as exc:  # noqa: BLE001
        return _reject("failed", ["adapter_rollback_error"], f"Rollback adapter failed: {exc}")

    return _finalize_rollback_receipt(
        {
            "schema_version": "1.0",
            "rollback_id": rollback_id,
            "receipt_id": receipt.receipt_id,
            "action_id": receipt.action_id,
            "target_alias": receipt.target_alias,
            "rollback_action": rb_action,
            "rollback_params": dict(receipt.rollback_params),
            "status": "rolled_back",
            "policy_verdict": "allow",
            "policy_reasons": ["tier2_rollback_verified"],
            "rolled_back_at": iso(when),
            "dry_run": dry_run,
            "adapter": exec_adapter.name,
            "command_preview": argv,
            "output_summary": clamp_text(output_summary, 600),
        }
    )
