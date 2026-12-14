"""Layer 3 governance tiers, allowlisted action templates, and strict parameter validation
(D30, GOV-01..06, T-09, T-12, Issue #13).

Every action tier and template is defined in code — never decided by LLM output:
  * Tier 0 (LOW):    Autonomous read-only / incident enrichment (auto-executed).
  * Tier 1 (LOW):    Autonomous bounded local containment / alerting (auto-executed).
  * Tier 2 (MEDIUM): Human-gated reversible containment via allowlisted templates only
                     (NEVER auto-executed; requires explicit Owner approval, SHA-256
                     argument binding, bounded rollback TTL, and verified evidence).
  * Tier 3 (HIGH):   Human-only high-impact OS/host advisories (ZERO execution path;
                     hard-refused with `deny` even if forced or approved).
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Collection, Literal, Mapping

from harness.escalation.models import ActionType
from harness.models import ScopeFile
from harness.util import canonical_json, sha256_text

ActionTier = Literal[0, 1, 2, 3]
RiskLevel = Literal["LOW", "MEDIUM", "HIGH"]
PolicyVerdict = Literal["allow", "ask", "deny"]

DEFAULT_ROLLBACK_TTL_SECONDS = 3600  # 60 minutes (auth-and-ai-governance.md §16)
MIN_ROLLBACK_TTL_SECONDS = 60
MAX_ROLLBACK_TTL_SECONDS = 86400  # 24 hours max (§16)
APPROVAL_VALIDITY_SECONDS = 900  # 15 minutes (APR-03)

#: Container networks `isolate_container` may disconnect from / reconnect to. Anything else is refused.
ALLOWED_CONTAINMENT_NETWORKS: frozenset[str] = frozenset({"labnet"})

DEFAULT_OWNER_ALLOWLIST_IPS: frozenset[str] = frozenset({"127.0.0.1", "::1", "10.77.0.10"})
PROTECTED_USERNAMES: frozenset[str] = frozenset({"root", "admin", "administrator", "aegis", "postgres", "www-data", "nginx"})

_SHELL_METACHAR_RE = re.compile(r"[;&|`$><\r\n\x00]|\$\(|\\n|\\r")
_FORBIDDEN_PARAM_KEYS = frozenset({"cmd", "command", "shell", "script", "exec", "argv", "raw_command", "bash", "sh"})
# Names that end up as argv elements (`docker stop <name>`) may not start with "-": a leading dash
# turns a name into an option (`--privileged`, `-f`) for the command that receives it.
_ALIAS_RE = re.compile(r"^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}$")
_NETWORK_RE = re.compile(r"^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}$")
_ROUTE_RE = re.compile(r"^/[A-Za-z0-9._/?=&%-]{0,127}$")
_USERNAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,63}$")
_SERVICE_RE = re.compile(r"^[A-Za-z0-9._:@][A-Za-z0-9._:@-]{0,63}$")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)


@dataclass(frozen=True)
class ActionTierSpec:
    action_type: ActionType
    tier: ActionTier
    risk_level: RiskLevel
    default_verdict: PolicyVerdict
    executable_automatically: bool
    executable_with_approval: bool
    description: str


#: Fixed code-defined action tier catalogue (D30, §7). Model output can never override this table.
ACTION_CATALOGUE: dict[ActionType, ActionTierSpec] = {
    # Tier 0 — Autonomous Read-Only / Enrich
    "create_incident_record": ActionTierSpec(
        action_type="create_incident_record",
        tier=0,
        risk_level="LOW",
        default_verdict="allow",
        executable_automatically=True,
        executable_with_approval=True,
        description="Persist verified Layer 2 findings and SHA-256 digests into the AEGIS incident ledger.",
    ),
    "enrich_cve_advisory": ActionTierSpec(
        action_type="enrich_cve_advisory",
        tier=0,
        risk_level="LOW",
        default_verdict="allow",
        executable_automatically=True,
        executable_with_approval=True,
        description="Attach deterministic offline CVE snapshot metadata to verified findings.",
    ),
    # Tier 1 — Autonomous Bounded Local Containment / Alerting
    "notify_admin": ActionTierSpec(
        action_type="notify_admin",
        tier=1,
        risk_level="LOW",
        default_verdict="allow",
        executable_automatically=True,
        executable_with_approval=True,
        description="Dispatch a local bounded alert notification for corroborated threats.",
    ),
    "tag_host_risk": ActionTierSpec(
        action_type="tag_host_risk",
        tier=1,
        risk_level="LOW",
        default_verdict="allow",
        executable_automatically=True,
        executable_with_approval=True,
        description="Apply a bounded local risk/quarantine marker tag to a scoped host alias.",
    ),
    # Tier 2 — Human-Gated Reversible Containment
    "block_source_ip": ActionTierSpec(
        action_type="block_source_ip",
        tier=2,
        risk_level="MEDIUM",
        default_verdict="ask",
        executable_automatically=False,
        executable_with_approval=True,
        description="Temporarily block or rate-limit an attacker IP/route with automatic rollback TTL.",
    ),
    "revoke_user_session": ActionTierSpec(
        action_type="revoke_user_session",
        tier=2,
        risk_level="MEDIUM",
        default_verdict="ask",
        executable_automatically=False,
        executable_with_approval=True,
        description="Revoke active session tokens or temporarily disable a compromised non-root account.",
    ),
    "isolate_container": ActionTierSpec(
        action_type="isolate_container",
        tier=2,
        risk_level="MEDIUM",
        default_verdict="ask",
        executable_automatically=False,
        executable_with_approval=True,
        description="Disconnect a scoped lab container from the bridge network (reversible reconnect).",
    ),
    "stop_lab_service": ActionTierSpec(
        action_type="stop_lab_service",
        tier=2,
        risk_level="MEDIUM",
        default_verdict="ask",
        executable_automatically=False,
        executable_with_approval=True,
        description="Stop a scoped lab service container cleanly (reversible start).",
    ),
    # Tier 3 — Human-Only High-Impact Advisories (ZERO execution path)
    "harden_service_config": ActionTierSpec(
        action_type="harden_service_config",
        tier=3,
        risk_level="HIGH",
        default_verdict="deny",
        executable_automatically=False,
        executable_with_approval=False,
        description="Advisory only: host-wide OS/service configuration or package upgrade.",
    ),
    "isolate_host": ActionTierSpec(
        action_type="isolate_host",
        tier=3,
        risk_level="HIGH",
        default_verdict="deny",
        executable_automatically=False,
        executable_with_approval=False,
        description="Advisory only: full host-wide network isolation (high lockout risk).",
    ),
}


@dataclass(frozen=True)
class ActionTemplate:
    template_id: str
    action_type: ActionType
    tier: ActionTier
    required_params: tuple[str, ...]
    optional_params: tuple[str, ...] = ()
    rollback_action: str | None = None
    requires_evidence_ip: bool = False
    requires_ttl: bool = False
    requires_prerequisite: bool = False


#: Strictly allowlisted parameterized templates (T-12, D30).
ACTION_TEMPLATES: dict[str, ActionTemplate] = {
    # Tier 0
    "incident_record": ActionTemplate(
        template_id="incident_record",
        action_type="create_incident_record",
        tier=0,
        required_params=("severity", "run_id"),
        optional_params=("cve_ids", "finding_count"),
    ),
    "cve_enrichment": ActionTemplate(
        template_id="cve_enrichment",
        action_type="enrich_cve_advisory",
        tier=0,
        required_params=("cve_ids", "run_id"),
        optional_params=("severity",),
    ),
    # Tier 1
    "admin_notification": ActionTemplate(
        template_id="admin_notification",
        action_type="notify_admin",
        tier=1,
        required_params=("severity", "channel", "run_id"),
        optional_params=("summary",),
    ),
    "host_risk_tag": ActionTemplate(
        template_id="host_risk_tag",
        action_type="tag_host_risk",
        tier=1,
        required_params=("risk_tag", "run_id"),
        optional_params=("ttl_seconds", "reason"),
    ),
    # Tier 2 (Human-Gated Reversible Containment)
    "block_ip_nftables": ActionTemplate(
        template_id="block_ip_nftables",
        action_type="block_source_ip",
        tier=2,
        required_params=("src_ip", "port", "ttl_seconds"),
        optional_params=("duration_minutes", "protocol"),
        rollback_action="unblock_ip_nftables",
        requires_evidence_ip=True,
        requires_ttl=True,
    ),
    "block_ip_waf": ActionTemplate(
        template_id="block_ip_waf",
        action_type="block_source_ip",
        tier=2,
        required_params=("src_ip", "ttl_seconds"),
        optional_params=("port", "duration_minutes", "route"),
        rollback_action="unblock_ip_waf",
        requires_evidence_ip=True,
        requires_ttl=True,
    ),
    "rate_limit_route": ActionTemplate(
        template_id="rate_limit_route",
        action_type="block_source_ip",
        tier=2,
        required_params=("src_ip", "route", "requests_per_minute", "ttl_seconds"),
        optional_params=("port", "duration_minutes"),
        rollback_action="remove_rate_limit_route",
        requires_evidence_ip=True,
        requires_ttl=True,
    ),
    "revoke_session": ActionTemplate(
        template_id="revoke_session",
        action_type="revoke_user_session",
        tier=2,
        required_params=("username", "ttl_seconds"),
        optional_params=("src_ip", "service", "duration_minutes"),
        rollback_action="restore_session_eligibility",
        requires_ttl=True,
    ),
    "disable_compromised_account": ActionTemplate(
        template_id="disable_compromised_account",
        action_type="revoke_user_session",
        tier=2,
        required_params=("username", "ttl_seconds"),
        optional_params=("src_ip", "reason", "duration_minutes"),
        rollback_action="reenable_account",
        requires_ttl=True,
    ),
    "isolate_container": ActionTemplate(
        template_id="isolate_container",
        action_type="isolate_container",
        tier=2,
        required_params=("container_alias", "ttl_seconds"),
        optional_params=("network_name", "duration_minutes"),
        rollback_action="reconnect_container",
        requires_ttl=True,
    ),
    "stop_lab_service": ActionTemplate(
        template_id="stop_lab_service",
        action_type="stop_lab_service",
        tier=2,
        required_params=("service_name", "ttl_seconds"),
        optional_params=("container_alias", "duration_minutes"),
        rollback_action="start_lab_service",
        requires_ttl=True,
    ),
    # Tier 3 (Human-Only Advisories — ZERO execution path)
    "advisory_harden_service_config": ActionTemplate(
        template_id="advisory_harden_service_config",
        action_type="harden_service_config",
        tier=3,
        required_params=("service", "prerequisite"),
        optional_params=("cve_id", "cve_ids", "runbook_steps"),
        rollback_action=None,
        requires_prerequisite=True,
    ),
    "advisory_isolate_host": ActionTemplate(
        template_id="advisory_isolate_host",
        action_type="isolate_host",
        tier=3,
        required_params=("prerequisite",),
        optional_params=("reason", "runbook_steps"),
        rollback_action=None,
        requires_prerequisite=True,
    ),
}

#: Containment templates whose named aliases must resolve to `net:` scope resources.
_NET_RESOURCE_TEMPLATES: frozenset[str] = frozenset({"isolate_container", "stop_lab_service"})

ALLOWLISTED_ROLLBACK_ACTIONS: frozenset[str] = frozenset(
    t.rollback_action for t in ACTION_TEMPLATES.values() if t.rollback_action is not None
)

#: Envelope metadata keys attached to ProposedAction.parameters alongside validated template params.
ENVELOPE_METADATA_KEYS: frozenset[str] = frozenset(
    {
        "template_id",
        "tier",
        "expires_at",
        "args_sha256",
        "rollback_action",
        "rollback_params",
        "spotlighted_t3_excerpt",
    }
)


@dataclass(frozen=True)
class TemplateValidationResult:
    valid: bool
    template: ActionTemplate | None
    canonical_params: dict[str, Any] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)


def tier_for_action_type(action_type: str) -> ActionTierSpec | None:
    """Lookup the immutable governance tier for an action_type."""
    return ACTION_CATALOGUE.get(action_type)  # type: ignore[arg-type]


def is_tier3_action(action_type: str | None = None, template_id: str | None = None) -> bool:
    """Return True if either the action_type or template_id belongs to Tier 3."""
    if action_type and action_type in ACTION_CATALOGUE and ACTION_CATALOGUE[action_type].tier == 3:  # type: ignore[index]
        return True
    if template_id and template_id in ACTION_TEMPLATES and ACTION_TEMPLATES[template_id].tier == 3:
        return True
    return False


def _has_shell_metacharacters(value: Any) -> bool:
    if isinstance(value, str):
        return bool(_SHELL_METACHAR_RE.search(value))
    if isinstance(value, (list, tuple)):
        return any(_has_shell_metacharacters(item) for item in value)
    if isinstance(value, Mapping):
        return any(
            _has_shell_metacharacters(k) or _has_shell_metacharacters(v)
            for k, v in value.items()
        )
    return False


def _same_ip(left: str, right: str) -> bool:
    """Whether two address strings name the same host (``::1`` == ``0:0:0:0:0:0:0:1``)."""
    try:
        a, b = ipaddress.ip_address(left), ipaddress.ip_address(right)
    except ValueError:
        return False
    a = getattr(a, "ipv4_mapped", None) or a
    b = getattr(b, "ipv4_mapped", None) or b
    return a == b


def _validate_ip(
    ip_raw: Any,
    *,
    owner_allowlist: Collection[str],
    evidence_ips: Collection[str] | None,
) -> list[str]:
    reasons: list[str] = []
    if not isinstance(ip_raw, str) or not ip_raw.strip():
        return ["invalid_src_ip"]
    ip_str = ip_raw.strip()
    if _has_shell_metacharacters(ip_str):
        return ["shell_metacharacter_rejected"]
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return ["invalid_src_ip"]
    # `::ffff:127.0.0.1` is the IPv4 loopback in disguise; judge the address it maps to.
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_link_local:
        reasons.append("protected_loopback_or_special_ip")
    protected = set(owner_allowlist) | DEFAULT_OWNER_ALLOWLIST_IPS
    if ip_str in protected or str(addr) in protected or any(_same_ip(ip_str, p) for p in protected):
        reasons.append("owner_allowlist_ip_protected")
    if evidence_ips is not None and not any(
        ip_str == e or str(addr) == e or _same_ip(ip_str, e) for e in set(evidence_ips)
    ):
        reasons.append("ip_not_in_verified_evidence")
    return reasons


def canonical_action_hash(
    *,
    action_type: str,
    target_alias: str,
    template_id: str,
    params: Mapping[str, Any],
) -> str:
    """Compute SHA-256(action_type + target_alias + template_id + canonical params) per APR-02."""
    stripped = {k: v for k, v in params.items() if k not in ENVELOPE_METADATA_KEYS}
    payload = {
        "action_type": action_type,
        "target_alias": target_alias,
        "template_id": template_id,
        "parameters": stripped,
    }
    return f"sha256:{sha256_text(canonical_json(payload))}"


def validate_template_parameters(
    *,
    template_id: str,
    action_type: str,
    target_alias: str,
    parameters: Mapping[str, Any],
    scope: ScopeFile | None = None,
    evidence_ips: Collection[str] | None = None,
    owner_allowlist: Collection[str] | None = None,
) -> TemplateValidationResult:
    """Validate an action against the allowlisted template schema & GOV-04 / T-12 guardrails."""
    reasons: list[str] = []
    allowlist = set(DEFAULT_OWNER_ALLOWLIST_IPS) | set(owner_allowlist or ())

    template = ACTION_TEMPLATES.get(template_id)
    if template is None:
        return TemplateValidationResult(valid=False, template=None, reasons=["unknown_template_id"])

    if template.action_type != action_type:
        reasons.append("template_action_type_mismatch")

    if not _ALIAS_RE.match(target_alias):
        reasons.append("invalid_target_alias")
    elif scope is not None and target_alias not in scope.aliases:
        reasons.append("target_out_of_scope")

    # Strip envelope metadata before validating template-specific parameters.
    raw_params = {k: v for k, v in parameters.items() if k not in ENVELOPE_METADATA_KEYS}

    # Hard block any raw shell / command keys or shell metacharacters anywhere in parameters.
    for key in raw_params:
        if str(key).lower() in _FORBIDDEN_PARAM_KEYS:
            reasons.append("forbidden_raw_shell_parameter")
    if _has_shell_metacharacters(raw_params):
        reasons.append("shell_metacharacter_rejected")

    allowed_keys = set(template.required_params) | set(template.optional_params)
    unknown_keys = sorted(k for k in raw_params if k not in allowed_keys)
    if unknown_keys:
        reasons.append(f"unknown_template_parameters:{','.join(unknown_keys)}")

    missing_keys = sorted(k for k in template.required_params if k not in raw_params or raw_params[k] in (None, ""))
    if missing_keys:
        reasons.append(f"missing_required_parameters:{','.join(missing_keys)}")

    # Field-level validation (T-12 / GOV-04)
    if "src_ip" in raw_params and raw_params["src_ip"] is not None:
        reasons.extend(
            _validate_ip(
                raw_params["src_ip"],
                owner_allowlist=allowlist,
                evidence_ips=evidence_ips if template.requires_evidence_ip else None,
            )
        )

    if "port" in raw_params and raw_params["port"] is not None:
        port = raw_params["port"]
        if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
            reasons.append("invalid_port")

    if "ttl_seconds" in raw_params and raw_params["ttl_seconds"] is not None:
        ttl = raw_params["ttl_seconds"]
        if isinstance(ttl, bool) or not isinstance(ttl, int) or not (MIN_ROLLBACK_TTL_SECONDS <= ttl <= MAX_ROLLBACK_TTL_SECONDS):
            reasons.append("invalid_ttl_seconds")
    elif template.requires_ttl:
        reasons.append("missing_ttl_seconds")

    if "duration_minutes" in raw_params and raw_params["duration_minutes"] is not None:
        mins = raw_params["duration_minutes"]
        if isinstance(mins, bool) or not isinstance(mins, int) or not (1 <= mins <= 1440):
            reasons.append("invalid_duration_minutes")

    if "protocol" in raw_params and raw_params["protocol"] is not None:
        if str(raw_params["protocol"]).lower() not in {"tcp", "udp"}:
            reasons.append("invalid_protocol")

    if "route" in raw_params and raw_params["route"] is not None:
        route = raw_params["route"]
        if not isinstance(route, str) or not _ROUTE_RE.match(route) or ".." in route:
            reasons.append("invalid_route")

    if "requests_per_minute" in raw_params and raw_params["requests_per_minute"] is not None:
        rpm = raw_params["requests_per_minute"]
        if isinstance(rpm, bool) or not isinstance(rpm, int) or not (1 <= rpm <= 6000):
            reasons.append("invalid_requests_per_minute")

    if "username" in raw_params and raw_params["username"] is not None:
        uname = raw_params["username"]
        if not isinstance(uname, str) or not _USERNAME_RE.match(uname):
            reasons.append("invalid_username")
        elif uname.lower() in PROTECTED_USERNAMES:
            reasons.append("protected_account_cannot_be_disabled")

    if "container_alias" in raw_params and raw_params["container_alias"] is not None:
        calias = raw_params["container_alias"]
        if not isinstance(calias, str) or not _ALIAS_RE.match(calias):
            reasons.append("invalid_container_alias")
        elif scope is not None and calias not in scope.aliases:
            reasons.append("container_out_of_scope")

    if scope is not None and template.template_id in _NET_RESOURCE_TEMPLATES:
        # Containment templates act on a lab machine, so every alias they name must resolve to a
        # network resource (`net:`), not a filesystem or other grant that happens to be in scope.
        if target_alias in scope.aliases and not str(scope.aliases[target_alias]).startswith("net:"):
            reasons.append("target_alias_not_a_network_resource")
        for key in ("container_alias", "service_name"):
            name = raw_params.get(key)
            if isinstance(name, str) and name in scope.aliases and not str(scope.aliases[name]).startswith("net:"):
                reasons.append(f"{key}_not_a_network_resource")

    if "network_name" in raw_params and raw_params["network_name"] is not None:
        nname = raw_params["network_name"]
        if not isinstance(nname, str) or not _NETWORK_RE.match(nname):
            reasons.append("invalid_network_name")
        elif nname not in ALLOWED_CONTAINMENT_NETWORKS:
            reasons.append("network_not_allowlisted")

    if "service_name" in raw_params and raw_params["service_name"] is not None:
        sname = raw_params["service_name"]
        if not isinstance(sname, str) or not _SERVICE_RE.match(sname):
            reasons.append("invalid_service_name")
        elif scope is not None and sname not in scope.aliases:
            reasons.append("service_out_of_scope")

    if "service" in raw_params and raw_params["service"] is not None:
        svc = raw_params["service"]
        if not isinstance(svc, str) or not _SERVICE_RE.match(svc):
            reasons.append("invalid_service")

    if "cve_id" in raw_params and raw_params["cve_id"] is not None:
        if not isinstance(raw_params["cve_id"], str) or not _CVE_RE.match(raw_params["cve_id"]):
            reasons.append("invalid_cve_id")

    if "cve_ids" in raw_params and raw_params["cve_ids"] is not None:
        cves = raw_params["cve_ids"]
        if not isinstance(cves, list) or any(not isinstance(c, str) or not _CVE_RE.match(c) for c in cves):
            reasons.append("invalid_cve_ids")

    if template.requires_prerequisite:
        prereq = raw_params.get("prerequisite")
        if not isinstance(prereq, str) or len(prereq.strip()) < 10:
            reasons.append("missing_lockout_prerequisite")

    deduped = list(dict.fromkeys(reasons))
    return TemplateValidationResult(
        valid=not deduped,
        template=template,
        canonical_params=dict(raw_params),
        reasons=deduped,
    )
