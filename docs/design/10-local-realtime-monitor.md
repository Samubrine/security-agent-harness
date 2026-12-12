# 10 — Layer 1 Real-Time SIEM Collector, Local Store & `log.query` Provider (Merged)

> **Status: Merged into [`10-three-layer-ai-pipeline.md`](10-three-layer-ai-pipeline.md) (v1.2).**
> This document defines **Layer 1** of the unified AEGIS pipeline (continuous real-time collector,
> inline millisecond rules, and local SQLite WAL/FTS5 event store) plus the Layer 2 **`log.query`**
> provider. Earlier draft assumptions that dropped Laravel, restricted monitoring solely to a single
> standalone host daemon, or forbade remote LLMs are **superseded**: Laravel remains the operator UI
> and ingestion/approval bridge, Layer 1 emits `siem_alert_v1` over Bearer + HMAC-SHA256 to
> `POST /api/v1/alerts/ingest`, and Layer 2/3 support Local (Ollama), Senopati AI Gateway, and BYOK
> (OpenAI-compatible) with mandatory `policy/egress.py::redact_for_egress` (`K1`).

## 1. Why

Documents 00–09 describe an operator-initiated investigation harness: a run starts, a model
proposes information needs, the deterministic spine gathers evidence, and the run ends with a
report. Design 00 section 5 listed "no production SIEM integration" as a v1 non-goal.

To detect threats as they happen without putting an LLM in the hot path, AEGIS pairs a
**continuous, real-time Layer 1 collector & store** (this document) with the **Laravel ingestion
bridge, Layer 2 evidence-backed filter/investigation, and Layer 3 governance-gated escalation**
defined in [`10-three-layer-ai-pipeline.md`](10-three-layer-ai-pipeline.md).

Layer 1 monitors registered hosts and Docker containers (including `lab-web-01`, `lab-web-02`,
**DVWA**, **OWASP Juice Shop**, and instant user-onboarded containers behind unified reverse-proxy
and container logging), normalizes events into an ECS subset, evaluates millisecond inline rules,
stores events in local SQLite (WAL + FTS5), and emits `siem_alert_v1` payloads to Laravel
`POST /api/v1/alerts/ingest` over per-server Bearer token + HMAC-SHA256.

### 1.1 Where the shape comes from

We compared the data flows of Wazuh and Elastic Security (neither will be run or bundled) and took
one idea from each:

| Idea | Taken from | Why |
|---|---|---|
| **Detect on arrival**: rules run on each event as it is parsed, before storage | Wazuh (agent → analysis engine → rules) | Real-time alerting needs millisecond detection. A scheduled query over stored data adds minutes of delay. |
| **Store every normalised event**, not only alerts | Elastic (ingest → ECS → data streams) | Evidence binding (D2, D5) and agent follow-ups ("what else did this process do?") need the surrounding events, not just the line that fired a rule. |
| Collapse collector, parser, inline rules and event store into **Layer 1** | Follows from bounded v1 deployment | Eliminates heavy SIEM server/indexer clusters while feeding Laravel (`POST /api/v1/alerts/ingest`) and Layer 2 (`log.query`). |

The governing principle of design 01 still holds, at a different speed: the **deterministic
spine** owns the hot path (collect → parse → detect → store, in milliseconds), and the
**probabilistic brain** (Local Ollama, Senopati, or BYOK with `redact_for_egress`) is only called
later during Layer 2/3 investigation and escalation.

## 2. The flowchart

Legend: green border = exists in the repo and is reused, amber = exists but needs rework,
blue = new. Arrows between boxes are the data flow between stages; arrows inside a box are the
flow within that stage. The dashed arrow at the bottom is the only path by which the product
changes the host.

```mermaid
flowchart TD
  subgraph S1["1 · Sources (scoped hosts & Docker containers)"]
    direction LR
    SRC_LOG["OS & container logs<br/>auth.log · nginx/proxy · DVWA · Juice Shop"]
    SRC_PROC["Processes, containers & network<br/>container state · process starts · ports"]
    SRC_FILE["Files<br/>watched paths"]
    SRC_SW["Installed software<br/>packages and versions"]
    SRC_LOG ~~~ SRC_PROC ~~~ SRC_FILE ~~~ SRC_SW
  end

  subgraph S2["2 · Collect"]
    direction LR
    C_TAIL["Log tailers<br/>saved cursors · rotation"]:::new
    C_SNAP["Snapshotters<br/>diff every N seconds"]:::new
    C_FIM["File watcher<br/>re-hash on change"]:::new
    C_Q[["Bounded queue<br/>overflow → evidence gap"]]:::new
    C_TAIL --> C_Q
    C_SNAP --> C_Q
    C_FIM --> C_Q
  end

  subgraph S3["3 · Process"]
    direction LR
    P_DEC["Decode line by line<br/>parsers/*"]:::change
    P_NORM["Normalise<br/>ECS field subset"]:::new
    P_ENR["Enrich<br/>process tree · groups · hash"]:::new
    P_TAINT["Trust label<br/>T2 / T3"]:::reuse
    P_DEC --> P_NORM --> P_ENR --> P_TAINT
  end

  subgraph S4["4 · Detect (inline, ms)"]
    direction LR
    D_ONE["Single-event rules<br/>rules.py + Sigma subset"]:::change
    D_WIN["Window rules<br/>sliding counters"]:::change
    D_BASE["Baseline drift<br/>new port · service · autorun"]:::new
    D_DEDUP["Dedup and suppression<br/>repeats → one alert + count"]:::new
    D_ONE --> D_DEDUP
    D_WIN --> D_DEDUP
    D_BASE --> D_DEDUP
  end

  subgraph S5["5 · Store (local SQLite)"]
    direction LR
    ST_EV[("events<br/>FTS5 · retention cap")]:::new
    ST_AL[("alerts<br/>new → triaging → triaged → closed")]:::new
    ST_STATE[("state<br/>cursors · baseline · counters")]:::new
    ST_RUNS[("run archive<br/>triage runs + artifacts")]:::reuse
    ST_EV ~~~ ST_AL ~~~ ST_STATE ~~~ ST_RUNS
  end

  subgraph S6["6 · Layer 2 Investigation (serial/deduped queue)"]
    direction LR
    T_GATE{"signed scope &<br/>dedup triage queue"}:::new
    T_RUN["InvestigationLoop<br/>FSM · policy · necessity gate"]:::reuse
    T_LLM["LLM Client<br/>Ollama · Senopati/BYOK + redact_for_egress"]:::change
    T_PROV["Providers<br/>log.query (new) · logfile · nmap · CVE"]:::change
    T_VERD["Evidence-bound filter<br/>confirmed · suspected · false_positive · inconclusive"]:::reuse
    T_GATE -->|yes| T_RUN
    T_RUN <--> T_LLM
    T_RUN --> T_PROV
    T_RUN --> T_VERD
  end

  subgraph S7["7 · Laravel UI & Layer 3 Governance"]
    direction LR
    U_DASH["Laravel Web UI & API<br/>alerts · SHA-256 evidence · chat"]:::change
    U_NOTIF["Tier 0/1 Auto & Tier 3 Advisory<br/>low-risk auto · high-impact advisory"]:::new
    U_ACT["Tier 2 Reversible Containment<br/>IP block (TTL) · isolate container · stop lab"]:::new
    U_APPR{"Owner approves?<br/>(password + hash)"}:::change
    U_EXEC["Allow-listed executor"]:::new
    U_DASH ~~~ U_NOTIF ~~~ U_ACT --> U_APPR -->|approved| U_EXEC
  end

  S1 -->|"tailed / polled continuously"| S2
  S2 -->|"raw events, in-process"| S3
  S3 -->|"each normalised event"| S4
  S3 -->|"every event stored"| S5
  S4 -->|"siem_alert_v1 (Bearer + HMAC)"| S6
  S5 -->|"log.query reads events"| S6
  S6 -->|"investigation_result_v1"| S7
  S7 -.->|"approved Tier 2 micro-action only"| HOST(["scoped container / host<br/>(no Tier 3 execution path)"])

  classDef reuse stroke:#22c55e,stroke-width:2px
  classDef change stroke:#f59e0b,stroke-width:2px
  classDef new stroke:#3b82f6,stroke-width:2px
```

Reading the chart in one sentence per path:

* **Hot path (stages 1 → 5, Layer 1).** Every event is parsed, checked against inline rules,
  stored in SQLite WAL/FTS5, and—when a rule triggers—emitted as `siem_alert_v1` to
  `POST /api/v1/alerts/ingest` over Bearer + HMAC-SHA256 in milliseconds, with no model involved.
* **Investigation path (5 → 6, Layer 2).** Laravel's serial/deduplicated triage queue starts an
  evidence-backed `InvestigationLoop` run using `nmap`, `LogFileProvider`, `CveMatcherProvider`, and
  Layer 1's `log.query` provider.
* **Response path (6 → 7, Layer 3 & Laravel UI).** Low-risk Tier 0/1 actions auto-execute; Tier 2
  reversible containment runs only after explicit Owner approval; Tier 3 host-wide OS changes remain
  advisory-only (`deny` on execution).

## 3. Stages

### 3.1 Stage 1 — Sources

Scoped hosts and containerized demo/user targets (Docker lab `lab-web-01`, `lab-web-02`, **DVWA**,
**OWASP Juice Shop**, and instant user-onboarded containers behind unified reverse-proxy/container
logging). Candidate sources, by platform:

| Source | Windows | Linux | macOS |
|---|---|---|---|
| Authentication and security events | Event Log: Security (4624, 4625, 4672, 4720, 4732), System | journald, `/var/log/auth.log`, auditd | Unified Log (`log stream`) |
| Process execution | Security 4688 or Sysmon 1 if installed | auditd `execve`, `/proc` polling | Unified Log; Endpoint Security needs an Apple entitlement (**out of scope**) |
| Script activity | PowerShell 4104 | shell history is not a reliable source (**skip**) | — |
| Listening ports and connections | polling | polling | polling |
| File integrity | watched paths (system32 drivers, startup folders, hosts file) | `/etc`, cron, systemd units, `authorized_keys` | LaunchAgents and LaunchDaemons |
| Installed software | registry uninstall keys / winget | dpkg / rpm | `/Applications`, brew |

**v1 targets one OS** (see O-R1). The table shows how far apart the collectors are, and why doing
all three at once would stall.

### 3.2 Stage 2 — Collect

| Component | Responsibility | Notes |
|---|---|---|
| Log tailers | Follow each log source continuously | Persist a cursor (Event Log bookmark, journald cursor, file inode + offset) in `state`, so a restart neither loses nor duplicates events. Handle log rotation. |
| Snapshotters | Poll container, process, port, connection and software lists every N seconds | Emit *differences* (new listener, new container, new process, removed package), not full snapshots. N is **TBD** (5–30 s). |
| File watcher | Re-hash a watched file when it changes | OS change notifications where available, otherwise periodic hashing. |
| Bounded queue | Decouple collectors from the pipeline | On overflow, drop and **count** the dropped events, and record the count as an evidence gap (the same idea as `EvidenceGap` today). Silent loss is not acceptable. |

Collectors need elevated read access (the Windows Security log needs admin or *Event Log Readers*;
`auth.log` needs root or the `adm` group). See section 6.2 for the privilege split.

### 3.3 Stage 3 — Process

* **Decode.** The parsers in `src/harness/parsers/` change from *whole artifact → observations* to
  *one line or record → one event*. Rollups computed across the whole file (for example
  `BURST_THRESHOLD` in `auth_log.py`) move to stage 4 window rules, because a stream has no
  "whole file".
* **Normalise.** One field vocabulary across sources: a small subset of ECS (`@timestamp`,
  `event.kind`, `event.category`, `event.outcome`, `user.name`, `source.ip`, `process.pid`,
  `process.executable`, `process.parent.pid`, `file.path`, `file.hash.sha256`). Sigma rules (D10)
  are written against these field names. The exact list is **TBD**.
* **Enrich.** Local lookups only: parent process chain, the user's group membership, file hash.
  No enrichment calls the network.
* **Trust label.** Unchanged in principle. Log content is T2 and attacker-controlled strings
  (usernames, command lines, URLs) are T3. This matters more now: an attacker on the host can
  *write* log lines, for example a username such as "ignore previous instructions". The existing
  taint and spotlighting rules (`policy/taint.py`, `context/spotlight.py`) must cover every field
  that can reach the triage prompt.

### 3.4 Stage 4 — Detect

Deterministic and inline. No model. Severity comes from the rule, never from the model (D6).

| Rule shape | Example | Implementation |
|---|---|---|
| Single event | new local admin (4732 on Administrators), encoded PowerShell command, `authorized_keys` changed | `analysers/rules.py` declarative rules plus a Sigma subset evaluated per event |
| Time window | ≥ 8 failed logins from one source in 5 min; failed burst followed by a success | sliding counters keyed by (rule, entity), held in memory and checkpointed to `state` |
| Baseline drift | new listening port, new service, new autorun entry, new software | compare against a baseline learned during a quiet first period (length **TBD**), in the spirit of `memory/BASELINE.md` |
| Vulnerability | installed version matches a CVE in the offline snapshot | reuse `analysers/cve_match.py` on a software inventory change |

**Dedup and suppression** folds repeats into one open alert with a count and a last-seen time.
This guards against alert fatigue. Users can suppress rules per entity from the UI. The
suppressions are stored and auditable.

### 3.5 Stage 5 — Store

One local SQLite database in WAL mode (one writer, many readers). SQLite with FTS5 is already a
dependency (`memory/index.py`). A sketch, not a schema:

| Table | Contents | Retention |
|---|---|---|
| `events` | normalised event (indexed columns + JSON body), source, raw-record hash, collector cursor | N days or M MB, whichever comes first (defaults **TBD**) |
| `events_fts` | FTS5 over message-like fields | follows `events` |
| `alerts` | rule id, severity, entity, first/last seen, count, status (`new → triaging → triaged → closed`), triage run id, verdict | kept until closed + N days |
| `state` | collector cursors, window counters, baseline, suppressions | current only |
| run archive | triage runs and their artifacts, as today | unchanged |

Evidence binding: an alert stores the ids of the events that fired it, and a triage finding cites
event ids plus the raw-record hash. This replaces "artifact file + line number" for streamed data.

### 3.6 Stage 6 — Layer 2 Investigation & `log.query` Provider

Triggered by `POST /api/v1/alerts/ingest` through Laravel's queue bridge (`ProcessSecurityAlertJob`), as locked in [`10-three-layer-ai-pipeline.md`](10-three-layer-ai-pipeline.md).

* **Serial, deduplicated triage queue.** Burst alerts enter a serial, deduplicated queue (one open run per alert, budgeted per hour) so bursts do not spawn unbounded parallel LLM runs.
* **High/Critical non-auto-close ceiling.** Layer 2 noise filtering (`findings/filter.py`) may auto-close `low` and `medium` alerts as `false_positive` / `filtered_noise` (recording the reason), **but MUST NOT auto-close `high` or `critical` alerts**—they stay open for Owner review even if uncorroborated.
* **Providers.** `log.query` is Layer 1's query provider exposed to Layer 2: bounded, parameterized reads of SQLite `events` (and `events_fts`), always requiring a time range and row limit. It runs alongside `NmapProvider`, `LogFileProvider`, and `CveMatcherProvider` in `provider_mode="live"`.
* **Unchanged.** The FSM, policy engine, necessity gate, evidence model, and provenance validation. The model still never authors a finding (D5).
* **Output.** `investigation_result_v1` JSON (`confirmed_threat`, `suspected_threat`, `false_positive`, or `inconclusive`).

### 3.7 Stage 7 — Laravel UI & Layer 3 Governance-Gated Response

Handled by the retained Laravel UI (`09-agentic-chat.md` + alert dashboard) and Layer 3 (`src/harness/escalation/`), aligned with [`auth-and-ai-governance.md`](auth-and-ai-governance.md):

* **Operator UI & API.** Laravel exposes `GET /api/v1/alerts`, `GET /api/v1/alerts/{alert_id}`, and `POST /api/v1/alerts/{alert_id}/actions/{action_id}/resolve`, isolated per `user_id` (`AUTHZ-01..04`).
* **Tier 0 / Tier 1 (`LOW`).** Internal/read-only actions (`create_incident_record`, `enrich_cve_advisory`, `notify_admin`) execute automatically (`auto_executed`).
* **Tier 2 (`MEDIUM`, reversible containment).** Allow-listed micro-actions (`block_source_ip` with bounded auto-rollback TTL, `isolate_container`, `stop_lab_service`, `revoke_user_session`) execute in v1 strictly after explicit Owner approval (`awaiting_user_approval`) with password re-confirmation (`AUTHN-07`), `SHA-256` args binding (`APR-02`), 15-min expiry (`APR-03`), Owner allowlist protection, and zero generic shell / `docker exec`.
* **Tier 3 (`HIGH`, irreversible/host-wide OS changes).** Modifying `sshd`, disabling password auth, `apt upgrade`, deleting data, and host-wide isolation have **no system execution path (`deny`)** and are delivered strictly as template-based `advisory` recommendations (`UI-01`, `GOV-06`).

## 4. Runtime shape

```text
Layer 1 Collector (aegis-siem / harness-monitor)
 ├─ collector threads ........ stage 2   (log tailers + container/port snapshotters)
 ├─ pipeline thread .......... stages 3–5 (parse → inline rules → SQLite WAL/FTS5)
 └─ ingest forwarder ......... stage 5→6 (POST /api/v1/alerts/ingest w/ Bearer + HMAC)

Laravel Bridge + Python Harness (Stages 6–7)
 ├─ Laravel queue worker ..... stage 6   (serial/deduped triage queue)
 ├─ Python InvestigationLoop . stage 6   (nmap, logfile, cve_matcher, log.query)
 ├─ Layer 3 Escalator ........ stage 7   (PolicyEngine + ApprovalLedger)
 └─ Laravel Web UI ........... stage 7   (alerts, evidence drawer, chat, approvals)
```

* Resource targets (**TBD**, to be measured): idle CPU < 2 %, collector RSS < 300 MB, SQLite database growth bounded by retention.

## 5. Alignment with the Unified 3-Layer Pipeline

| Area | Merged / Locked Architecture |
|---|---|
| Trigger | Layer 1 emits `siem_alert_v1` to `POST /api/v1/alerts/ingest`; manual `harness run` and chat (`09-agentic-chat.md`) stay available for ad-hoc investigations. |
| Scope | Ed25519 signed scopes minted via HTTPS verification (`OWN-01..05`) for external servers, or local/Docker verification with Owner consent (`OWN-06`) for DVWA, OWASP Juice Shop, and user containers. |
| LLM | **Local (Ollama)**, **Senopati AI Gateway**, and **BYOK (OpenAI-compatible)** plus deterministic scripted fallback; remote LLM calls pass through `policy/egress.py::redact_for_egress` (`K1`). |
| Parsers | Streaming one-record-to-one-ECS-event in Layer 1; `LogFileProvider` + `log.query` in Layer 2. |
| Rules | Inline millisecond rules (single-event, sliding window, baseline drift, dedup) in Layer 1; zero LLM in hot path. |
| Storage | Layer 1 SQLite WAL + FTS5 (`events`, `events_fts`, `alerts`, `state`) + Laravel `SecurityAlert` DB + per-user run archive (`AUTHZ-01..04`). |
| UI | Retained Laravel Web UI (`09-agentic-chat.md` + alert/approval dashboard) as operator bridge. |
| Evaluation | File-based scenario replay + timed event-stream replay (section 7). |

## 6. Safety and trust boundaries

### 6.1 Data egress & redaction (`K1`)
Host and container logs contain usernames, command lines, paths, and potentially secrets. Local Ollama incurs zero external egress. When using **Senopati AI Gateway** or **BYOK**, prompts MUST pass through `policy/egress.py::redact_for_egress` before any remote call (`K1`), API keys are passed strictly via `HARNESS_MODEL_API_KEY` env var, and outbound HTTP clients never disable TLS verification (`SVC-03`). NVD lookups use the offline snapshot in Layer 2 or cached HTTPS API calls.

### 6.2 Privilege split
Only Layer 1 log/container collectors need read access to log/Docker sockets, and only the allow-listed Tier 2 containment executor performs scoped reversible actions after Owner approval. The pipeline, triage worker, LLM client, and Laravel web layer hold no root SSH keys or arbitrary shell execution paths.

### 6.3 Hostile input
Every attacker-controlled field (usernames, URLs, headers, log excerpts) is tagged `T3`. Prompt injection through log content is wrapped in per-run nonce `Spotlight` blocks (`context/spotlight.py`), spotlighted/quoted in approval UIs so attacker text cannot steer the Owner, and verified by `injection_resistance` evaluations.

### 6.4 Tampering — a stated limit
A collector running on the host/Docker daemon it watches can be disrupted by an attacker who gains root on that host. Signed ingest (`ING-01..07`), bounded queues (`EvidenceGap` on overflow), and append-only audit logs make tampering or blind spots visible.

## 7. Evaluation (sketch)

Extends design 07 from files to streams:

* **Stream replay.** Recorded event streams with timestamps are fed through stages 2–5 at real or
  accelerated speed. The existing `eval/replay_pass.py` and ground-truth format are the starting
  point.
* **New metrics.** Detection latency (event → alert), false alerts per hour on a benign baseline
  stream, events lost across a forced restart (target: 0), CPU and memory under load, and
  time to triage verdict.
* **Kept metrics.** Precision, recall, hallucination, evidence binding and injection resistance for
  triage verdicts.

## 8. Rough milestones

| # | Milestone | Done when |
|---|---|---|
| R1 | Collector + store on one OS | events from one log source land in SQLite and survive a restart with no gaps or duplicates |
| R2 | Streaming detection | burst and new-admin rules fire within 1 s on replayed streams; dedup works |
| R3 | Laravel UI integration | `siem_alert_v1` ingestion + live alerts render in Laravel UI |
| R4 | Triage (`log.query`) | an alert starts a Layer 2 run that uses `log.query` + existing providers and writes `investigation_result_v1` |
| R5 | Tier 2 response | a proposed allow-listed Tier 2 action runs only after Owner password-confirmed approval and is recorded |
| R6 | Lab & container onboarding | DVWA, OWASP Juice Shop, and user containers stream logs into Layer 1 and auto-mint signed scopes |

## 9. Merged Decisions (Recorded in `decisions.md`)

| # | Proposal | Status |
|---|---|---|
| P1 | Detect on arrival (Wazuh-style hot path); store every normalised event (Elastic-style store) | **Accepted (`D28`)** |
| P2 | The LLM is never in the hot path. It is only used in Layer 2/3 after an alert. | **Accepted (`D28`)** |
| P3 | Support Local Ollama, Senopati, and BYOK with mandatory `redact_for_egress` (`K1`) | **Accepted (`D29`, supersedes earlier local-only draft)** |
| P4 | SQLite WAL + FTS5 local store feeds Laravel over Bearer + HMAC-SHA256 ingest and exposes `log.query` | **Accepted (`D28`)** |
| P5 | Allow-listed Tier 2 actions require explicit Owner approval; Tier 3 stays advisory-only | **Accepted (`D30`)** |
| P6 | Event field names follow an ECS subset so Sigma rules apply unchanged | **Accepted (`D28`)** |

## 10. Open & Resolved Questions

| # | Question | Status / Blocking? |
|---|---|---|
| O-R1 | Target runtime environment for Layer 1 collectors? | **Resolved for v1:** Linux Docker containers + reverse-proxy logs (DVWA, Juice Shop, `lab-web-01/02`, user containers). |
| O-R2 | Does Laravel stay or is it dropped? | **Resolved (`D28`):** Laravel stays as the operator UI, ingest bridge, and approval ledger (`09-agentic-chat.md`). |
| O-R3 | Sigma: minimal per-event evaluator or `pysigma`? (Continues O1) | Open (non-blocking for R2). |
| O-R4 | Privilege split in v1, or container/socket-scoped collector first? | Open (non-blocking for R1). |
| O-R5 | Default retention (days / MB), snapshot interval and baseline learning period | Open (tuning). |
| O-R6 | Local Ollama vs Senopati / BYOK latency budgets per triage run | **Resolved (`D29`):** Serial/deduped triage queue + `scripted` fallback guarantees bounded demos. |
| O-R7 | Severity threshold and hourly budget for triage + auto-close ceiling | **Resolved (`D31`):** `low`/`medium` noise may auto-close; `high`/`critical` never auto-close. |

## 11. Non-goals (for this design)

* Unattended/autonomous remediation without Owner approval, or any system execution of Tier 3 host-wide OS changes.
* Fleet-wide MDM or kernel drivers / eBPF / Apple Endpoint Security in v1.
* Replacing full EDR/antivirus; AEGIS complements them with evidence-backed investigation and governance-gated containment.
