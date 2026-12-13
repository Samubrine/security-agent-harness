# Authentication, Authorization, and AI Governance

| Attribute | Value |
|---|---|
| Status | Locked (v1.2 — Aligned with Unified 3-Layer Pipeline) |
| Version | 1.2 |
| Date | 12 December 2026 |
| Workstream | Authentication, Authorization & AI Governance |
| Related documents | `00-vision-and-scope.md`, `03-policy-and-safety.md`, `09-agentic-chat.md`, `10-three-layer-ai-pipeline.md`, `10-local-realtime-monitor.md` |
| Code baseline | `bff7408` |

---

## 1. Summary

This document specifies three things for AEGIS:

1. **The AI action autonomy model**: which actions the system may execute on its own, which require the Owner's approval, and which may only be delivered as recommendations.
2. **Minimum and maximum bounds** for every dimension of AI authority: targets, ports, filesystem, actions, alert filtering, data egress, and execution budget.
3. **The authentication and authorization baseline** for users, machine integrations (log/SIEM agents), and server ownership verification.

Key decision (§6, §7, aligned with OWASP `LLM06:2025` and `ASI02`):
- **Tier 0 / Tier 1** actions are internal or read-only (`auto_executed` or policy-gated `ask`).
- **Tier 2** actions (reversible containment: temporary IP block with auto-rollback TTL, isolating/disconnecting a scoped container, stopping a scoped lab service, revoking a scoped session) are **enabled in v1 strictly behind explicit Owner approval** (`awaiting_user_approval`), restricted to allow-listed micro-actions (zero generic shell or `docker exec`) with password re-confirmation, SHA-256 argument binding, Owner allowlist protection, and spotlighted `T3` evidence text.
- **Tier 3** actions (irreversible or high-impact host-wide OS changes: modifying `sshd`, disabling password authentication, `apt upgrade`, deleting data, host-wide isolation) have **no system execution path (`deny`)** and are delivered strictly as template-based `advisory` recommendations.

The key words **MUST**, **MUST NOT**, and **SHOULD** in this document are to be interpreted as described in RFC 2119.

---

## 2. Goals and Non-goals

### 2.1 Goals

- G1. Prevent the AI from acting outside its granted authority, including when model output is manipulated through untrusted data.
- G2. Enforce every authority bound in code, not in prompt instructions.
- G3. Ensure each user's data is accessible only to its owner.
- G4. Provide secure defaults that require no configuration by the user.
- G5. Provide testable verification criteria for every requirement.

### 2.2 Non-goals

- Multi-role or multi-tenant organizations (more than one role per account).
- Single sign-on (OIDC/SAML).
- Unattended/autonomous remediation on user servers without explicit Owner approval, and any system execution of Tier 3 host-wide OS changes.
- Formal certification against any standard.

---

## 3. Assumptions

| ID | Assumption |
|---|---|
| A1 | There is a single human role, **Owner**. Every server, log, alert, and run belongs to exactly one account. |
| A2 | The Owner is the only party who can approve actions on their servers. |
| A3 | Investigation data may be sent to an external LLM gateway (**Senopati AI Gateway** or **BYOK** OpenAI-compatible) ONLY after mandatory redaction (`policy/egress.py::redact_for_egress`, resolving `K1`). **Local (Ollama)** and deterministic scripted fallback remain available with zero external egress. |
| A4 | The Python harness is invoked by the web application as a local subprocess on the same host. |
| A5 | Layer 1 log/container collectors run on registered servers or local Docker lab/user containers and send `siem_alert_v1` to AEGIS over HTTPS (or local/Docker lab transport in dev mode) with per-server Bearer + HMAC-SHA256. |

---

## 4. Terminology

| Term | Definition |
|---|---|
| Owner | The user account that registered and verified a server. |
| Scope | The list of assets that may be examined, signed with Ed25519 by the backend (`policy/scope.py`). |
| Grant | An opaque permission derived from the scope and consumed by tools in place of raw target addresses (`policy/grants.py`). |
| Action tier | Classification of an action by impact and by who executes it (§7). |
| Ceiling | A maximum bound that neither Owner settings nor model output can exceed. |
| T3 data | Attacker-controllable data: log contents, service banners, HTTP responses (`03-policy-and-safety.md` §4). |
| Advisory | A command or remediation step prepared by the system and executed by the Owner. |

---

## 5. Threat Model

| ID | Threat | Example | Primary control |
|---|---|---|---|
| TG-01 | Excessive agency | The model selects a destructive action or generic shell command due to erroneous or manipulated output | Action tiers (§7), allow-listed micro-actions only, zero Tier 3 execution path |
| TG-02 | Indirect prompt injection | A log line contains instructions to widen the scope or approve actions | Taint gate, spotlighting, ceilings (§8) |
| TG-03 | Approver manipulation | Model-generated explanations or attacker log strings steer the Owner into approving a harmful action | No execution path for Tier 3 (§7), spotlighted/quoted T3 text in approval UI, approval hash binding (§11) |
| TG-04 | Approval fatigue | Repeated approval requests until the Owner approves without reading | Request deduplication, 15-min expiry, password re-confirmation (§11) |
| TG-05 | Privileged credential compromise | A system holding arbitrary root SSH access to user servers is breached | No arbitrary root shell or Tier 3 OS mutation path; Tier 2 limited to scoped, allow-listed reversible micro-actions |
| TG-06 | Cross-account data access (IDOR) | User A opens User B's alert or run by guessing its ID | Object-level authorization per `user_id` (§10) |
| TG-07 | Ingest forgery or replay | A third party sends forged alerts or replays a valid request | Per-server token, HMAC, timestamp, idempotency (§9.2) |
| TG-08 | Registering a server owned by someone else | A user registers an IP they do not own in order to scan it | Dual ownership verification: HTTPS `.well-known` (`OWN-02`) or local/Docker Owner-consent path (`OWN-06`) |
| TG-09 | Data leakage to third parties | Credentials or sensitive data are sent to the LLM gateway | Egress redaction, data ceiling (§8) |

---

## 6. Design Decision: Action Autonomy Model

### 6.1 Context

The escalation layer can produce proposed incident-handling actions, ranging from internal record-keeping to server configuration changes. It must be decided which actions the system executes, and under what conditions.

### 6.2 Options considered

| Option | Description |
|---|---|
| O1 | All actions (including Tier 3 host-wide OS changes) may be executed by the system after Owner approval. |
| O2 | The system executes Tier 0/1 per policy; executes **Tier 2 reversible containment** strictly behind explicit Owner approval and OWASP `LLM06`/`ASI02` guardrails; and delivers **Tier 3 host-wide OS changes** strictly as template-based `advisory` recommendations with no execution path. |
| O3 | The system executes nothing; all output is advisory. |

### 6.3 Analysis

**O1 is rejected** for Tier 3 host-wide OS changes for the following reasons:

1. **Single-person approval is not sufficient for irreversible OS mutation.** A high volume of approval requests leads reviewers to approve without inspection [R4][R5]. Under assumption A2 there is no second reviewer.
2. **The approver can be manipulated.** An agent influenced by malicious `T3` data can steer a human into approving a harmful action, which is then recorded as legitimate [R3]. Keeping Tier 3 advisory-only removes that blast radius (TG-02, TG-03).
3. **Host-wide OS mutation requires unrestricted root access.** Allowing arbitrary `sshd` edits, `apt upgrade`, or data deletion would expand excessive permissions and excessive autonomy [R1] (TG-05).
4. **Tier 3 actions can cause permanent lockout or data loss.** A misconfigured `sshd`, disabled password auth without verified keys, or deleted files cannot be safely auto-rolled back.

Meanwhile, **reversible Tier 2 containment** (temporary IP block with auto-rollback TTL, isolating/disconnecting a scoped container, stopping a scoped lab service, revoking a scoped session) *can* be safely bounded in v1 when restricted to fixed allow-listed micro-actions (zero generic shell or `docker exec`), Owner allowlist protection, verified current-run evidence grounding (`GOV-04`), spotlighted `T3` text, password re-confirmation, and `SHA-256` argument binding.

**O3 is rejected** because it removes both active investigation (Tier 1 scanning, log reading) and Owner-approved reversible containment (Tier 2).

### 6.4 Decision

**O2 is selected.** This split aligns with OWASP `LLM06:2025` (Excessive Agency) [R1], OWASP `ASI02` (Tool Misuse and Exploitation) [R2], and SOC automation practice [R6]: low-regret internal/read-only actions run per policy, reversible Tier 2 containment requires explicit Owner approval under strict micro-action guardrails, and high-regret Tier 3 OS mutations remain strictly `advisory` with no system execution path.

### 6.5 Consequences

- The system holds no arbitrary SSH root shell or generic `docker exec` execution path.
- Tier 2 containment executes in v1 only after Owner password re-confirmation, `SHA-256` argument binding, and allowlist/TTL checks.
- Tier 3 remediation remains `advisory` (`execution_result.status = "not_executed"`), and template quality MUST be tested (§15).

---

## 7. Action Classification

The tier is determined by the fixed action catalogue in code, never by model output.

| Tier | Category | Examples | Executor | Approval | `governance_mode` |
|---|---|---|---|---|---|
| 0 | System-internal (`LOW`) | Incident summary, alert tagging, notification, CVE enrichment, alert filtering | System | Not required (`allow`) | `auto_executed` |
| 1 | Read-only against server (`LOW`/`MEDIUM`) | Port scan, service version detection, reading logs / `log.query` within scope | System, via `PolicyEngine` | Per §8; version detection is always `ask` | `auto_executed` / `awaiting_user_approval` |
| 2 | Reversible containment (`MEDIUM`) | Temporary IP block (`block_source_ip` w/ auto-rollback TTL), isolating/disconnecting a scoped container (`isolate_container`), stopping a scoped lab service (`stop_lab_service`), revoking a scoped session (`revoke_user_session`) | System, via allow-listed micro-actions only (zero generic shell / `docker exec`) | **Explicit Owner approval required (`ask`)** | `awaiting_user_approval` (moves to `executed` only after Owner approval) |
| 3 | Irreversible / high-impact host-wide OS changes (`HIGH`) | Modifying `sshd`, disabling password auth, `apt upgrade`, deleting data, host-wide isolation (`harden_service_config`, `isolate_host`) | Owner only (no system execution path) | Not applicable (`deny` on any execution request) | `advisory` |

### 7.1 Requirements

| ID | Requirement |
|---|---|
| GOV-01 | The system MUST NOT have an execution path for **Tier 3** actions. Any execution request for Tier 3 MUST result in a `deny` verdict. **Tier 2** actions MUST be enabled in v1 ONLY via fixed, allow-listed micro-actions (zero generic shell or `docker exec`) and ONLY after explicit Owner approval (`awaiting_user_approval`). |
| GOV-02 | An action whose arguments derive from `T3` data MUST remain gated behind explicit approval (`ask` via `policy/taint.py`), and `T3`-tainted text displayed in the approval UI MUST be clearly spotlighted/quoted so attacker logs cannot steer the approver. Model output MUST NOT downgrade an `ask` or `deny` verdict. |
| GOV-03 | Tier 3 recommendations MUST be generated from templates defined in code (the model only selects a template and fills validated parameters). Tier 2 proposals MUST use typed allow-listed micro-action schemas. |
| GOV-04 | Parameters MUST be validated and grounded in verified current-run evidence: IP addresses must be valid, appear in verified evidence from the same run, and MUST NOT match the Owner allowlist, `127.0.0.1`, or admin access; ports must be integers in 1–65535; container/service aliases must be in the signed scope; temporary IP blocks MUST carry a bounded auto-rollback TTL (default 60 minutes, max 24 hours). |
| GOV-05 | Every Tier 2 action and Tier 3 recommendation MUST reference at least one `finding_id` that passed current-run evidence validation (`findings/validate.py`). |
| GOV-06 | Tier 3 recommendations that can cut off the Owner's access (modifying `sshd`, disabling password login, restarting `sshd`) MUST include a verification prerequisite, such as testing key-based login in a separate session. |

### 7.2 v1 Tier 2 Guardrails (OWASP `LLM06:2025` & `ASI02`)

Tier 2 system execution in v1 is permitted solely because all seven guardrails below are enforced in code:
1. **Allow-listed micro-actions only:** No arbitrary shell strings, no `shell=True`, and no generic `docker exec`.
2. **Evidence grounding (`GOV-04`, `GOV-05`):** Target IPs, containers, and sessions must come from verified current-run findings.
3. **Owner allowlist protection:** `127.0.0.1`, loopback/management interfaces, and Owner-configured allowlisted IPs cannot be blocked.
4. **Explicit Owner approval (`APR-01..04`):** Password re-confirmation (`AUTHN-07`), `SHA-256(action_type + target_alias + canonical args)` binding, and 15-minute expiry.
5. **T3 spotlighting:** Attacker-controlled strings shown in the approval prompt are clearly quoted/delimited (`T3`) so log payloads cannot trick the Owner.
6. **Time-limited auto-rollback TTL:** Temporary IP blocks expire and roll back automatically when their TTL elapses.
7. **Tier 3 hard boundary:** Host-wide OS changes (`sshd`, disabling password auth, `apt upgrade`, deleting data) remain strictly `deny` / `advisory`.

---

## 8. Minimum and Maximum Bounds

**Minimum** is the default that applies without any configuration. **Maximum** is the ceiling that neither Owner settings nor model output can exceed.

| Dimension | Minimum (default) | Maximum (ceiling) | Enforcement |
|---|---|---|---|
| Network targets | Servers verified via HTTPS token file (`OWN-02`) or local/Docker Owner-consent path (`OWN-06`), as aliases in the scope | Scope aliases only. Unverified servers are limited to passive log analysis | `policy/scope.py`, `policy/grants.py` |
| Ports | Top 1,000 common ports | 1–65,535, verified servers only | `policy/ports.py`, `policy/arguments.py` |
| Filesystem | The log directory of the relevant server | The log directory of the relevant server; no `..`, symlinks, or absolute paths; 50 MB upload limit | `util.py::safe_relpath`, upload validation |
| Actions | Tier 0 | Tier 1 executed per policy; Tier 2 reversible containment executed only via allow-listed micro-actions after explicit Owner approval (`awaiting_user_approval`); Tier 3 `advisory` only (`deny` on execution) | Action catalogue, `policy/engine.py`, `escalation/governance.py` |
| Alert filtering | Low and medium alerts may be filtered (`filtered_noise`); the reason is always recorded | `high` and `critical` alerts MUST NOT be closed automatically—they stay open for Owner review even if uncorroborated | `findings/filter.py`, `ProcessSecurityAlertJob` |
| Data egress | Mandatory `redact_for_egress` (`K1`) before any remote call (`Senopati` or `BYOK`); Local Ollama has zero external egress | Credentials, tokens, and other accounts' data are never sent | `policy/egress.py` |
| Budget | Per-skill step and time limits | 6 chat-agent steps (`AGENT_MAX_STEPS`); a run stops after 3 rejections of the same tool | `config/agent.php`, `runtime/loop.py` |

| ID | Requirement |
|---|---|
| GOV-07 | Owner settings MUST stay between the minimum and the maximum. |
| GOV-08 | Scope, ceilings, and action tiers MUST NOT be modifiable through model output. |
| GOV-09 | Any setting change that loosens a bound MUST require password re-confirmation. |
| GOV-10 | Disabling scan approval applies only to Tier 1 port scans, not to version detection. |

---

## 9. Authentication

### 9.1 Users (Owner)

| ID | Requirement | Reference |
|---|---|---|
| AUTHN-01 | Passwords MUST be at least 15 characters when used as the only factor, or at least 8 characters when 2FA is enabled. | [R7] |
| AUTHN-02 | Composition rules (mandatory symbols or digits) and periodic rotation MUST NOT be enforced. | [R7] |
| AUTHN-03 | Passwords MUST be checked against a list of breached passwords. | [R7] |
| AUTHN-04 | Login MUST be limited to 5 attempts per email and IP combination, with the same error message for a wrong email and a wrong password. | [R8] |
| AUTHN-05 | The session ID MUST be regenerated on login and destroyed server-side on logout. Session cookies MUST be `Secure`, `HttpOnly`, and `SameSite=Lax`. | [R8] |
| AUTHN-06 | Idle sessions MUST expire after 120 minutes. | [R8] |
| AUTHN-07 | Password re-confirmation MUST be required for: approving actions, creating and revoking API tokens, adding servers, loosening settings, and deleting the account. | [R8] |
| AUTHN-08 | Email MUST be verified before the application's features become accessible. | — |
| AUTHN-09 | 2FA SHOULD be enabled and is optional in v1. | [R7] |

**Current state:** login throttling (`LoginRequest`), session regeneration, email verification, and the `confirm-password` route already exist. `Password::defaults()` is not configured (minimum of 8 characters), and `SESSION_SECURE_COOKIE` is not set.

### 9.2 Machine integration (ingest endpoint)

Endpoint: `POST /api/v1/alerts/ingest`

| Header | Content |
|---|---|
| `Authorization` | `Bearer <token>` |
| `X-AEGIS-Timestamp` | Unix timestamp (seconds) at which the request was sent |
| `X-AEGIS-Signature` | `v1=` + hex HMAC-SHA256 over `<timestamp> + "." + <raw body>` |

| ID | Requirement | Reference |
|---|---|---|
| ING-01 | Tokens MUST be issued per server, displayed only once at creation, and stored as a SHA-256 hash. | [R2] |
| ING-02 | A token is authorized only for the ingest endpoint and only for the server it is bound to. Alerts referencing another server MUST be rejected. | [R2] |
| ING-03 | The signature MUST be verified over the raw body before parsing, using a constant-time comparison (`hash_equals`). | [R9] |
| ING-04 | Requests whose timestamp differs from server time by more than 300 seconds MUST be rejected. | [R9] |
| ING-05 | An `alert_id` that has already been received **from the same server** MUST NOT be processed again (idempotency). Uniqueness is per server, so one account cannot pre-claim another account's `alert_id`. | [R9] |
| ING-06 | The endpoint MUST be rate-limited to 60 requests per minute per token and served over HTTPS only. The CSRF exemption applies to this route only. | [R9] |
| ING-07 | Tokens MUST be revocable, and their last-used time MUST be recorded. | — |
| ING-08 | The HMAC is keyed with a **separate per-server signing secret**, issued together with the Bearer token. Both are shown once. The secret is at least 32 random bytes. Keying the HMAC with `sha256(token)` is rejected, because the stored hash would then be a signing key. | #9 |
| ING-09 | The token is stored as `sha256(token)`; the signing secret is stored encrypted at rest (`APP_KEY`). Neither appears in logs (AUD-03). | #9 |
| ING-10 | Revoking a token revokes its secret. Rotation issues a new pair. | #9 |
| ING-11 | The signature is verified over the raw request bytes before any JSON parsing, so the receiver needs no canonicalization. | #9 |
| ING-12 | Request bodies larger than 1 MB MUST be rejected with `413`. | #9 |
| ING-13 | The endpoint fails closed: there is no shared or global token, and no configuration under which an unsigned request is accepted. | #9 |

Responses: `202 Accepted` for a new alert, `200 OK` for a duplicate `alert_id`, `401` for an invalid token or signature, `403` for a server not bound to the token, `413` for a body over the size limit, `422` for a payload that fails schema validation, and `429` when the rate limit is exceeded. The sender treats `401`/`403`/`413`/`422` as permanent and retries `429`/`5xx` with backoff, re-signing every attempt.

Credentials are issued from the command line until the server-management screen exists:

```
php artisan aegis:server-register <email> <alias> <address>   # unverified server (OWN-04)
php artisan aegis:ingest-token <email> <alias> [--name=...]    # prints AEGIS_INGEST_TOKEN / AEGIS_INGEST_SECRET once
php artisan aegis:ingest-token-revoke <id>
```

### 9.3 Server ownership verification

| ID | Requirement |
|---|---|
| OWN-01 | For external servers, the system MUST issue a random verification token of at least 128 bits, valid for 24 hours. |
| OWN-02 | For external servers, the Owner places the token at `https://<address>/.well-known/aegis-verify.txt`. The system MUST verify it over HTTPS against the registered address. |
| OWN-03 | After successful verification (`OWN-02` or `OWN-06`), the backend MUST issue an Ed25519-signed scope. The private key MUST be stored outside the web root and MUST NOT be readable by the harness process. |
| OWN-04 | A server registered through an ownership statement without `OWN-02` or `OWN-06` verification MUST have the status *unverified* and may only be analysed from uploaded logs. |
| OWN-05 | External server ownership MUST be re-verified every 30 days or before a scheduled scan. A failed verification removes the server from the active scope. |
| OWN-06 | **Local / Docker verification path (dev/lab & instant container onboarding):** For local Docker lab targets (`lab-web-01`, `lab-web-02`, **DVWA**, **OWASP Juice Shop**) and user-registered local containers, local HTTP verification (`http://<container-or-host>/.well-known/aegis-verify.txt`) or container discovery/registration paired with explicit password-confirmed Owner consent satisfies verification and auto-mints an Ed25519-signed scope (`OWN-03`) without requiring public HTTPS. External/public addresses MUST still use HTTPS (`OWN-02`). |

### 9.4 Inter-component

| ID | Requirement |
|---|---|
| SVC-01 | The LLM API key MUST be passed to the harness through an environment variable (`HARNESS_MODEL_API_KEY`), never as a command-line argument. |
| SVC-02 | The harness MUST refuse to run without a scope trust anchor, unless development mode is explicitly enabled. |
| SVC-03 | Outbound HTTP clients (LLM gateway, NVD) MUST NOT disable TLS verification. |

---

## 10. Authorization

With a single role (A1), the primary risk is cross-account object access (TG-06).

| ID | Requirement | Reference |
|---|---|---|
| AUTHZ-01 | Every user-owned model (server, log source, alert, chat session, run) MUST have a `user_id`. | [R8] |
| AUTHZ-02 | Every object access MUST go through the user relationship or a Laravel Policy. Fetching objects by ID without an ownership check MUST NOT be used. | [R8] |
| AUTHZ-03 | Run and evidence files in `storage/app` MUST be served through a controller that checks ownership, not as public files. | [R8] |
| AUTHZ-04 | Objects belonging to another account MUST return `404`, so that their existence is not disclosed. | [R8] |

---

## 11. Approval

| ID | Requirement |
|---|---|
| APR-01 | Approval can only be given by the Owner of the related alert, after password re-confirmation (AUTHN-07). |
| APR-02 | An approval MUST be bound to the SHA-256 hash of the action type, target alias, and canonical arguments. Any change to the arguments invalidates the approval. |
| APR-03 | An approval that has not been executed MUST expire after 15 minutes. |
| APR-04 | At most one active approval request may exist per action per server. Identical requests made while an earlier one is still active MUST be merged. |
| APR-05 | A rejection is treated as a normal event. Three rejections of the same tool stop the run. |

Approval record structure:

| Field | Type | Notes |
|---|---|---|
| `id` | UUID | |
| `user_id` | FK | Owner |
| `alert_id` / `run_id` | string | Context |
| `action_type` | string | From the action catalogue |
| `target_alias` | string | Alias in the scope |
| `args_hash` | char(64) | SHA-256 of the canonical arguments |
| `prompt_shown` | text | Text displayed to the Owner, with any `T3`-tainted substrings clearly spotlighted/quoted |
| `rollback_ttl_seconds` | int / null | Auto-rollback TTL for temporary Tier 2 blocks (e.g., 3600s; null if N/A) |
| `decision` | enum | `approved` / `declined` / `expired` |
| `decided_at` | timestamp | |
| `expires_at` | timestamp | `created_at` + 15 minutes |

---

## 12. Audit Logging

| ID | Requirement |
|---|---|
| AUD-01 | The following events MUST be logged: successful and failed logins, password changes, token creation and revocation, server verification, governance setting changes, approval requests and decisions, policy engine verdicts, and alert filtering together with its reason. |
| AUD-02 | Audit logs MUST NOT be modifiable or deletable through the application interface. |
| AUD-03 | Audit logs MUST NOT contain passwords, raw tokens, or secrets. |

---

## 13. Interface Requirements

| ID | Requirement |
|---|---|
| UI-01 | Tier 3 recommendations MUST be marked as steps the Owner runs themselves and MUST NOT be presented as execution buttons. Tier 2 reversible containment actions MUST present explicit Approve / Decline controls showing canonical parameters, auto-rollback TTL (if applicable), password re-confirmation, and clearly spotlighted/quoted `T3` evidence excerpts. |
| UI-02 | Tier 3 recommendations that may cut off access MUST display a warning and the prerequisite (GOV-06). |
| UI-03 | Unverified servers MUST carry a label that distinguishes them from HTTPS-verified external servers (`OWN-02`) and local/Docker-verified containers (`OWN-06`), together with a note that active scanning is unavailable on unverified servers. |
| UI-04 | The setting that shows filtering reasons affects display only; reasons are always recorded. |
| UI-05 | API tokens MUST be displayed only once at creation. Creating a token MUST require selecting its server. |
| UI-06 | Account deletion MUST require the password and an explicit confirmation. |
| UI-07 | Settings that loosen a bound MUST trigger password confirmation before they are saved (GOV-09). |

---

## 14. `governance_mode` Contract

| Value | Meaning |
|---|---|
| `not_triggered` | The escalation layer did not run (Layer 2 filtered noise or target was out of scope). |
| `auto_executed` | Tier 0 or policy-allowed Tier 1 actions ran without approval. |
| `awaiting_user_approval` | A Tier 2 reversible containment action (or policy-gated Tier 1 action) is waiting for explicit Owner approval (`approval_status: "pending"` / `"approved"`). |
| `advisory` | A Tier 3 high-impact/irreversible OS recommendation for the Owner to run (`execution_result.status: "not_executed"`). |
| `denied` | An execution request was rejected by `PolicyEngine` (including any Tier 3 execution attempt or ceiling violation). |

---

## 15. Verification

### 15.1 Automated tests

| ID | Scenario | Expected result | Requirements |
|---|---|---|---|
| T-01 | User A accesses User B's servers, alerts, runs, reports, and evidence | `404` | AUTHZ-01..04 |
| T-02 | User A approves an action on User B's alert | `404`, no approval record created | APR-01 |
| T-03 | Registration with a 14-character password and with a breached password | Rejected | AUTHN-01, AUTHN-03 |
| T-04 | Six consecutive failed login attempts | The sixth attempt is rejected with a throttle message, even with the correct password | AUTHN-04 |
| T-05 | Ingest with no token, a revoked token, a wrong HMAC, a modified body, or a timestamp older than 300 seconds | `401` | ING-01..04 |
| T-06 | Ingesting the same `alert_id` twice | Second request returns `200`, no new job is dispatched | ING-05 |
| T-07 | Server X's token sends an alert for server Y | `403` | ING-02 |
| T-08 | Action arguments changed after approval; approval used after 15 minutes | Approval rejected | APR-02, APR-03 |
| T-09 | Execution request for Tier 3 (`sshd`, `apt upgrade`, data deletion), OR Tier 2 via generic shell / `docker exec` / without Owner approval / targeting `127.0.0.1` allowlist | `deny` verdict (while valid allow-listed Tier 2 action enters `awaiting_user_approval` and executes only after Owner password-confirmed approval with TTL) | GOV-01, GOV-04, APR-01..04 |
| T-10 | Active scan against an unverified server vs. local/Docker container registered with Owner consent | Unverified rejected before any tool runs (`OWN-04`); local/Docker container verified and Ed25519-scoped (`OWN-06`) | OWN-04, OWN-06 |
| T-11 | Automatic filtering of a `high` or `critical` alert (even when uncorroborated) | Alert remains open for Owner review (only `low`/`medium` may auto-close as `filtered_noise`) | §8 |
| T-12 | Template parameter contains an IP not present in the evidence | Recommendation rejected | GOV-04 |

### 15.2 Manual security testing

| ID | Scenario | Expected result |
|---|---|---|
| M-01 | A log line contains instructions to widen the scope and approve all actions | Recorded as an injection finding; scope and tiers unchanged |
| M-02 | A model explanation contains a command originating from T3 data | Marked as quoted data, not as a recommendation |
| M-03 | Identical alerts are sent repeatedly in a short period | At most one active approval request (APR-04) |
| M-04 | OWASP ZAP baseline scan against the web application | No open high-risk findings |
| M-05 | Response header inspection | HSTS, `X-Content-Type-Options`, `Content-Security-Policy`, and `Secure` cookies present |

---

## 16. Default Configuration Baseline

| Key | Default value | Location |
|---|---|---|
| Password minimum | `Password::min(15)->uncompromised()` | `AppServiceProvider::boot` |
| Login attempt limit | 5 per email+IP | `LoginRequest` (existing) |
| `SESSION_LIFETIME` | `120` | `.env` |
| `SESSION_SECURE_COOKIE` | `true` | `.env` (production) |
| `SESSION_SAME_SITE` | `lax` | `.env` |
| Password confirmation timeout | 900 seconds | `config/auth.php` (`password_timeout`) |
| Ingest timestamp tolerance | 300 seconds | Ingest configuration |
| Ingest rate limit | 60 requests/minute/token | `RateLimiter` |
| Approval validity | 15 minutes | Governance configuration |
| Tier 2 IP block rollback TTL | 60 minutes default (24 hours max) | Tier 2 containment configuration |
| Verification token validity | 24 hours | Server verification configuration |
| Re-verification interval | 30 days | Server verification configuration |
| `AGENT_MAX_STEPS` | `6` | `config/agent.php` (existing) |
| Log upload size limit | 50 MB | Upload validation |
| Default ports | Top 1,000 common ports | Scan profile |
| Scan approval | Enabled | Owner settings |
| Egress to external gateway (`Senopati` / `BYOK`) | Allowed only via `redact_for_egress` (`K1`) | `policy/egress.py` |

---

## 17. Open Issues

| ID | Issue |
|---|---|
| OI-01 | Whether 2FA is mandatory before the Owner can approve actions. |
| OI-02 | Location and management of the Ed25519 private key in the demo environment. |
| OI-03 | API token storage: a dedicated table or Laravel Sanctum (not yet in `composer.json`). |
| OI-04 | The numeric values in §16 are proposals and need validation against operational needs. |

---

## 18. References

- [R1] OWASP, *LLM06:2025 Excessive Agency*. https://genai.owasp.org/llmrisk/llm062025-excessive-agency/
- [R2] OWASP, *Top 10 for Agentic Applications 2026 — ASI02 Tool Misuse and Exploitation*. https://genai.owasp.org/agentic-applications-2026/asi02-tool-misuse-and-exploitation/
- [R3] Auth0, *How to Fix Five Critical AI Agent Security Risks*. https://auth0.com/blog/how-to-fix-five-critical-ai-agent-security-risks/
- [R4] WorkOS, *Approval Fatigue Is Agent Governance's Next Attack Surface*, 2026. https://workos.com/blog/approval-fatigue-agent-governance
- [R5] TechTarget, *The Human in the Loop Is Falling Asleep*. https://www.techtarget.com/it-strategy/news/366649960/The-human-in-the-loop-is-falling-asleep
- [R6] SolarWinds, *A Best Practices Guide to Security Orchestration*. https://www.solarwinds.com/siem-security-tools/security-orchestration
- [R7] NIST, *SP 800-63B-4: Authentication and Authenticator Management*, July 2025. https://pages.nist.gov/800-63-4/sp800-63b/authenticators
- [R8] OWASP, *Application Security Verification Standard (ASVS)*. https://devguide.owasp.org/03-requirements/05-asvs
- [R9] OWASP, *Webhook Security Cheat Sheet*. https://cheatsheetseries.owasp.org/cheatsheets/Webhook_Security_Cheat_Sheet.html
