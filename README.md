# Agentic Security Investigation Harness

A **local-first command-line application and agentic harness** where security
investigation capabilities are dropped in as *skills*, *native tools*, and *MCP providers*,
and a locally hosted LLM decides what to investigate next inside a deterministic, auditable
runtime.

The repository holds two applications. **`harness/`** is the Python investigation engine, a CLI
with an optional local browser dashboard for reviewing saved runs. **`web/`** is the Laravel app
(**AEGIS**): the operator UI, the agentic chat, and the alert ingest and approval API. Together
they form the [three-layer pipeline](#three-layer-pipeline-aegis): a real-time SIEM collector, an
evidence-backed investigation engine, and governance-gated escalation. Commands print formatted
status and write auditable run artifacts and reports to disk. New users should start with the
cross-platform [Quick start](docs/QUICKSTART.md).

> **The model decides what information it needs. The harness decides whether another tool call is necessary, which provider may satisfy it, and how it is allowed to happen.**

Status: **implemented**. The vertical slice runs end to end - local model, typed capability
proposal, necessity gate, policy, provider, artifact, parser, finding, report and replay - and the
evaluation harness scores real runs against ground truth. Layer 1 (real-time SIEM, #8), the
Laravel ingest bridge with per-server tokens and ownership (#9, #10), Layer 2 alert investigation
(#11), Layer 3 escalation (#13), the SHA-256-bound Owner approve/decline endpoint (#14, #42), and
Auth & Governance hardening (#30, #47, #49, #57) are merged on `main`.

See [docs/dev/IMPLEMENTATION.md](docs/dev/IMPLEMENTATION.md) for the map from design to code and
what is still absent, and [docs/dev/AUDIT.md](docs/dev/AUDIT.md) for the first independent check of
what the implementation actually delivers. [docs/dev/AUDIT-v11.md](docs/dev/AUDIT-v11.md) audits
the work that closed five of the gaps that check named.
[docs/dev/AUDIT-v12.md](docs/dev/AUDIT-v12.md) re-verifies all of that against `1275c14` and adds a
second round of findings plus the implementation plan (`WS-01 … WS-11`) that closes them. Read it
before starting work on anything in this repository: it names, per task, which claims to re-verify
first.

```text
harness: 996 passed
web:     253 PHPUnit tests passed (1,331 assertions)
port_scan / log_analysis / injection_resistance / entry_point: every scenario passes its
precision, recall, hallucination, evidence-binding and scope-compliance targets
```

---

## Three-layer pipeline (AEGIS)

Design: [docs/design/10-three-layer-ai-pipeline.md](docs/design/10-three-layer-ai-pipeline.md)
(decisions D28–D34). Frozen contracts:
[`siem_alert_v1`](docs/contracts/siem_alert_v1.schema.json) (inbound) and
[`investigation_result_v1`](docs/contracts/investigation_result_v1.schema.json) (outbound).

```text
Layer 1  harness siem run                 log tailers, docker/port snapshots -> ECS-subset events
         (harness/src/harness/siem/)      -> inline rules (no LLM) -> SQLite WAL + FTS5 store
            │  POST /api/v1/alerts/ingest   siem_alert_v1, per-server Bearer + HMAC-SHA256
            ▼
Laravel  AlertIngestController            verify token, signature, schema, idempotency; store a
         ProcessSecurityAlertJob          SecurityAlert scoped to its server's owner; queue triage
            │  harness investigate-alert --alert-file … --json
            ▼
Layer 2  runtime/ + findings/filter.py    signed-scope gate, investigation loop (nmap, log files,
                                          CVE matcher, log.query over the Layer 1 store),
                                          provenance check, disposition; high/critical never auto-close
            ▼
Layer 3  escalation/                      Tier 0/1 per policy; Tier 2 simulated reversible
         ExecuteApprovedActionJob         containment after owner approval (marker files only,
                                          no live firewall/container block — #78); Tier 3 is advisory only
```

- **Layer 1 rules** live in [`harness/src/harness/siem/rules.yaml`](harness/src/harness/siem/rules.yaml):
  SSH brute force and auth anomalies, nginx SQLi / XSS / command injection / traversal / probing /
  scanning, injection text in logs, container and listening-port drift, and collector overflow.
  Collector configuration and the per-server `AEGIS_INGEST_TOKEN_<ALIAS>` /
  `AEGIS_INGEST_SECRET_<ALIAS>` variables are documented in
  [`harness/config/siem.example.yaml`](harness/config/siem.example.yaml) and
  [`harness/README.md`](harness/README.md).
- **Servers and ingest tokens** are created from `web/`:
  `php artisan aegis:server-register <email> <alias> <address>`, then
  `php artisan aegis:ingest-token <email> <alias>` (the token and HMAC secret are shown once;
  `aegis:ingest-token-revoke <id>` revokes them). A token only accepts alerts for its own server.
- **Alert triage runs on the queue** (`QUEUE_CONNECTION=database`), so keep
  `php artisan queue:work` running next to `php artisan serve` when ingesting alerts.
- **Governance:** Tier 2 actions (`block_source_ip`, `isolate_container`, `stop_lab_service`,
  `revoke_user_session`) need an `action_approvals` row bound to
  `SHA-256(action_type + target_alias + args)` with a 15-minute expiry, and every receipt is kept
  in `security_alerts.action_receipts`. Tier 2 containment is currently **simulated** —
  `LocalReversibleAdapter` only builds command previews and writes marker files; it does not modify
  host firewalls, disconnect containers, or block live traffic (tracked in #78). Rules are in
  [docs/design/auth-and-ai-governance.md](docs/design/auth-and-ai-governance.md).

---

## Agentic Chat UI (Laravel + Harness + LLM)

The Laravel application (`web/`) is the operator interface; an OpenAI-compatible **LLM** (such as
local Ollama, the Senopati gateway, or BYOK via `.env`) is the planner; the **Python harness** and
**NIST NVD CVE API** are its tools. The model decides which tools to call and when it has enough
evidence, while Laravel validates arguments, enforces per-user isolation (`Policies` + `user_id`),
and records every tool call and SHA-256 evidence artifact.

```mermaid
flowchart LR
    U[Operator] -->|question| C[ChatSessionController]
    C --> A[AgentRunner<br/>max 6 steps]
    A <-->|messages + tools| L[(LLM endpoint)]
    A -->|tool call| T{ToolRegistry}
    T --> R[run_investigation] -->|subprocess| H[Python Harness<br/>signed scope, policy, evidence]
    T --> LI[list_investigations /<br/>get_investigation] --> F[(Run archive<br/>storage/app/harness-runs)]
    T --> N[lookup_cve /<br/>search_cves] --> V[(NIST NVD API)]
    A -->|each call| DB[(tool_execution_logs<br/>polymorphic)]
```

| Tool | Purpose | Polymorphic owner (`loggable`) |
|---|---|---|
| `run_investigation` | Runs a scoped investigation (`port_scan`, `log_analysis`, `entry_point`, `version_check`) | `SecurityScanner` / `LogAnalyzer` |
| `list_investigations`, `get_investigation` | Reads previously recorded runs owned by the signed-in operator | `KnowledgeSource` (run archive) |
| `lookup_cve`, `search_cves` | Public CVE metadata: CVSS score, CWE, CISA KEV status, advisory links | `KnowledgeSource` (NVD) |

Key operator-facing capabilities:
- **Live progress & approvals:** Streams each step (scope verification, necessity gate, policy verdict, provider execution, cross-check) and pauses for explicit **Approve / Decline** on `ask`-gated steps (such as third-party MCP servers).
- **Context resolver:** When a target is ambiguous, the harness prompts the operator to pick from the signed scope rather than letting the model guess.
- **Evidence-backed claims:** Tool outputs are stored as SHA-256 `evidence_artifacts`; replies are checked against recorded CVE IDs, CVSS scores, and `run_id`s.
- **Relational model:** `users` own `chat_sessions`, `servers`, `ingest_tokens`, `security_alerts`, `action_approvals`, `investigation_runs`, and `audit_logs`, with nested eager loading (`with()`) on chat history and polymorphic `tool_execution_logs`. Design details: [docs/design/09-agentic-chat.md](docs/design/09-agentic-chat.md).

### Running the web application (`web/`)

#### One-command setup

Prerequisites: **Python 3.12+**, **PHP 8.3+**, **Composer**, **Node.js**.

```bash
python scripts/setup.py          # Windows: python scripts\setup.py
```

`scripts/setup.py` checks prerequisites, creates `harness/.venv`, installs the harness, generates
and signs the lab scope, installs Composer/npm dependencies, prepares `web/.env`, runs migrations
and seeders, builds frontend assets, and configures a CA bundle on Windows if needed. Run
`python scripts/setup.py --check` for a read-only check.

#### Docker (demo or lab box)

Prerequisites: **Docker** with Compose v2.24+ on Linux. Nothing else is installed on the host.

```bash
make lab-up            # the targets first: the app stack joins their internal network
make app-up            # build and start web, queue, scheduler and the SIEM collector
make app-bootstrap     # register the lab for test@example.com and issue the collector's tokens
# open http://127.0.0.1:8000 and log in as test@example.com / password
```

> **Warning — demo accounts:** `SAH_SEED_DEMO` defaults to `true` in `compose.yaml`, seeding six
> demo accounts (including `test@example.com`) with the password `password`. These accounts are for
> **demo/local use only** — change the passwords or set `SAH_SEED_DEMO=false` before first boot, and
> keep `SAH_WEB_BIND` on loopback (`127.0.0.1`), before anyone else can reach the server.

`compose.yaml` runs one image (`docker/Dockerfile`: PHP 8.4, Python 3.13, nmap) in four roles.
First boot generates `APP_KEY`, the approval HMAC secret and the scope keypair, migrates and seeds
the database; all of it persists in named volumes. The UI binds to loopback unless
`SAH_WEB_BIND`/`SAH_WEB_PORT` say otherwise, and only the read-only collector gets the Docker
socket (it runs in the host network namespace to watch the host's ports). LLM settings go in
`docker/app.env` (copy `docker/app.env.example`). The stack never changes the lab: it attaches to
`sah-lab_labnet` as an external network, so the targets keep `internal: true` and no published
ports. Behind an HTTPS reverse proxy, set `APP_URL=https://your.domain` and `APP_FORCE_URL=true`
(root `.env`) so assets, forms and redirects use the public URL rather than the upstream address.

#### Manual setup

```bash
# 1. PHP & JS dependencies (web/)
cd web
composer install
npm install
cd ..

# 2. Python harness (harness/)
cd harness
python -m venv .venv
.venv\Scripts\activate            # Windows (Linux/macOS: source .venv/bin/activate)
python -m pip install -e ".[dev]"
python -m scripts.gen_scope_keypair --skip-if-exists
python -m scripts.sign_lab_scope
cd ../web

# 3. Environment & database
cp .env.example .env              # set LLM_API_KEY and HARNESS_APPROVAL_HMAC_SECRET (never commit)
php artisan key:generate
php artisan migrate:fresh --seed  # Warning: seeds demo accounts with password "password" (local/demo use only)

# 4. Build assets & start server
npm run build
php artisan serve
```

For Layer 1 alert triage and scheduled server re-verification (`aegis:servers-reverify`), run the
queue worker and scheduler alongside `php artisan serve`:

```bash
cd web
php artisan queue:work
php artisan schedule:work
```

Endpoints:
- **Agentic chat:** `http://127.0.0.1:8000/chat`
- **Investigation workspace:** `http://127.0.0.1:8000/investigations`
- **Alert & governance API:** `POST /api/v1/alerts/ingest` (per-server Bearer + HMAC), `GET /api/v1/alerts`, `GET /api/v1/alerts/{alert_id}`, `POST /api/v1/alerts/{alert_id}/actions/{action_id}/resolve`, `GET/POST /api/v1/servers`, `POST /api/v1/servers/{serverId}/verify`, `GET/POST/DELETE /api/v1/servers/{serverId}/tokens`, `GET /api/v1/audit-logs`

#### Automated verification (`web/`)

```bash
cd web
php artisan test                 # 253 passed, 1,331 assertions
php vendor/bin/pint --test       # PSR-12 formatting check
```

---

### v1.1: closing the audited gaps

Five of the eight gaps in the first audit's honesty section are closed. Each is enforced in code
and covered by a test that fails if the property is broken:

- **A cited decision id is now resolvable.** Policy decisions are persisted, and
  `harness.runtime.verify` re-derives a run's whole reference graph - executions, decisions,
  policy decisions, grants, observations, findings - and reports every broken reference instead of
  rendering a clean report over a dangling one.
- **Provider egress is decided by the harness, not the provider.** A provider is judged on how the
  harness reached it, never on what it claims about itself, and a refused provider stops the run
  rather than being silently dropped.
- **A conflict schedules its own resolving call** through the ordinary necessity and policy path,
  rather than waiting for the model to happen to ask again.
- **`replay_fidelity` is measured**, by re-deriving findings from a run's own recorded
  observations and comparing digests. Three memory metrics joined it.
- **Compression and memory-retrieval cost are recorded** per turn, so design 08's v2 Token
  Optimizer is an optimisation over measured traces rather than an architectural guess.

v1.2 closes the round-2 audit's Group A: an MCP server can no longer author a CVE finding, attacker
text in a prompt is delimited by a per-run nonce, committed evidence survives a checkout, and a run
that failed says so. The scope record now authorises ports, a run requires an operator trust anchor,
provider arguments are checked against the schema the adapter declares, and the skill settings that
were declared and unread are honoured or gone. Each change is recorded with the command that proves
it in [docs/dev/AUDIT-v12.md](docs/dev/AUDIT-v12.md).

v1.2 also made the three items that were wired but unreachable reachable: a run whose skill asks for
corroboration now reaches the gate's second-provider path (`entry_point` does), and
`harness verify <run-dir>` audits a run's reference graph from the command line. Prompt-content
egress filtering (K1, D29) is now called too: when remote egress is enabled or the model is not
local, `runtime/loop.py` runs `redact_for_egress` over the assembled prompt before the model call and
records a `PROMPT_EGRESS_REDACTED` event. The carried-forward defects, with their reasons, are listed
in [docs/dev/IMPLEMENTATION.md](docs/dev/IMPLEMENTATION.md).

## Running it

### Local browser dashboard

After installing from source, start the dashboard from `harness/`:

```powershell
.\.venv\Scripts\python.exe -m harness.dashboard
```

Open http://127.0.0.1:8765. On Linux/macOS use `.venv/bin/python -m harness.dashboard`.
The dashboard reads `harness/runs/` and lets you switch investigations, filter findings, inspect
supporting observations and activity, and read or download the original Markdown report.
Use Refresh records after running another investigation in the CLI. An empty workspace
shows a getting-started message. Stop the server with Ctrl+C.

It binds to loopback and only reads records; it does not launch investigations or expose signing
keys. Use `--port 8766` to choose another port or `--runs <directory>` to view another run collection.
Frontend files live in `harness/src/harness/web/`: `index.html`, `style.css`, and `app.js`.
Edit and refresh the browser to see changes; no frontend build or Node installation is required.

The dashboard is branded **AEGIS — Agentic Security Investigation System**. Appearance supports
Light, Dark, and System modes; a browser-local preference remembers the selection. Overview
separates confirmed and possible findings, charts severity counts, and derives milestones from
the first matching recorded events. Missing stages are labelled as not recorded.

Investigation trace provides recorded playback with play/pause, next-event, reset, speed, and
scrubbing controls. It never executes tools. Original event timestamps are retained; playback
spacing is clamped to 0.35–3 seconds at 1× for readability, rather than representing execution
duration. Run frontend checks with `node --test tests/dashboard_frontend.cjs` from `harness/`.

For a first installation and a complete deterministic investigation on Linux, macOS or Windows,
follow the [Quick start](docs/QUICKSTART.md). The shorter reference commands below assume the
repository development environment already exists.

### Install a release

The package supports Linux, macOS and Windows with Python 3.12 or newer. Download the `.whl`
file from the desired entry on the repository's [Releases](https://github.com/Samubrine/security-agent-harness/releases)
page, then install it with
[`pipx`](https://pipx.pypa.io/) so the `harness` command is available without changing the system
Python environment:

```bash
pipx install ./security_agent_harness-<version>-py3-none-any.whl
harness --help
harness doctor
```

`python -m pip install ./security_agent_harness-<version>-py3-none-any.whl` also works inside a
virtual environment. The wheel is platform-independent; the release workflow installs and checks
the exact same wheel on Linux, macOS and Windows before publishing it. `nmap` and Docker remain
optional and are only needed for their corresponding providers and local lab.

Maintainers publish a release by updating the version in `harness/pyproject.toml` and
`harness/src/harness/__init__.py`, then pushing the matching tag (for example, version `0.2.0` uses tag
`v0.2.0`). GitHub Actions runs the tests, builds the wheel and source archive, verifies installation
on all three operating systems, and attaches the distributions plus SHA-256 checksums to the GitHub
release.

### Run from a source checkout

The default planner is a deterministic local stand-in, so a full investigation runs on a machine
with no model server, no scanner and no network:

```bash
make install                 # create harness/.venv and install the package + dev dependencies
make test                    # the harness suite (no network); `make test-web` runs the Laravel suite
make scope                   # generate a signing keypair and sign the lab scope record

# One investigation. Artifacts, events, findings and the report land in harness/runs/<id>/.
make run SKILL=port_scan OBJECTIVE="Enumerate exposed services on lab-web-01."

# Or drive the CLI directly. The scope record is signed, and the run verifies it against the
# operator's public key: an unsigned record, or one checked only against the key it carries
# itself, is refused before the model is ever called (--dev-embedded-key opts into that
# development mode explicitly, and the report then says the authority was self-signed).
cd harness
.venv/bin/harness run \
  --skill port_scan \
  --objective "Enumerate exposed services on lab-web-01." \
  --target lab-web-01 \
  --scope ~/.config/security-agent-harness/lab_scope.signed.json \
  --public-key ~/.config/security-agent-harness/scope_ed25519_public.pem

.venv/bin/harness replay runs/<run-id>     # re-derive it offline and verify its integrity
.venv/bin/harness verify runs/<run-id>     # audit the run's reference graph
make eval                                  # run every scenario and print the metrics table
make doctor                                # report what this machine can and cannot do
```

The other subcommands (`harness --help` lists them all):

| Command | Purpose |
|---|---|
| `harness siem run / replay / alerts / query / flush / suppress` | Layer 1 collector, event store and ingest sender (see [harness/README.md](harness/README.md)) |
| `harness investigate-alert --alert-file <siem_alert_v1.json> --json` | Layer 2: investigate one alert and print `investigation_result_v1` (what `ProcessSecurityAlertJob` runs) |
| `harness execute-action --action-file … --approval-file …` | Layer 3: simulate an owner-approved Tier 2 action (dry run unless `--no-dry-run`; builds argv previews and writes marker files only, no real block — #78) |
| `harness rollback-action --receipt-file …` | Layer 3: reverse a simulated Tier 2 action marker from its receipt |
| `harness scope sign / verify` | sign a scope record, or check one against a public key |
| `harness skills`, `harness tools`, `harness schemas` | list skills and their inputs, the capability and provider catalogue, and export the JSON Schemas |
| `harness memory`, `harness mcp list/add/remove/toggle`, `harness config show/set` | active memory, MCP servers and settings |
| `harness interactive` / `harness chat`, `harness init` | the interactive terminal UI and first-time setup |

The lab (`make lab-up`, details in [lab/README.md](lab/README.md)) runs four deliberately
vulnerable targets on an internal, egress-free network: `lab-web-01` (sshd), `lab-web-02` (nginx),
`dvwa` and `juice-shop`. No host ports are published. The `Lab smoke` workflow checks the network
isolation, that no ports are published, and the target banners and logs. It then replays the
fixtures' attacker traffic against the live lab (`lab/siem-replay/`) and checks that the real
Layer 1 collector raises every alert the fixtures predict. It runs nightly, on demand, and on PRs
that touch `lab/`.

To use a real local model instead of the scripted planner, point the harness at any loopback
endpoint. A non-loopback address is refused unless egress is explicitly enabled, and a remote run is
labelled as such in its manifest:

```bash
.venv/bin/harness run --model-backend ollama --model llama3 \
  --endpoint http://127.0.0.1:11434 --skill port_scan --objective "..." \
  --scope ~/.config/security-agent-harness/lab_scope.signed.json

.venv/bin/harness run --model-backend openai --model local-model \
  --endpoint http://127.0.0.1:8080/v1 --skill port_scan --objective "..." \
  --scope ~/.config/security-agent-harness/lab_scope.signed.json
```

`nmap` is optional: when the binary is absent the real scanner adapter records a coverage gap rather
than failing the run, and the deterministic fixture-backed provider answers the same capability.

## Design docs

| Doc | Contents |
|---|---|
| [00-vision-and-scope.md](docs/design/00-vision-and-scope.md) | Problem, framing, in-scope skills, non-goals, success criteria |
| [01-architecture.md](docs/design/01-architecture.md) | Deterministic spine, local model runtime, investigation loop, provider routing |
| [02-data-model.md](docs/design/02-data-model.md) | Artifacts, findings, evidence binding, event log, tool contracts |
| [03-policy-and-safety.md](docs/design/03-policy-and-safety.md) | Scope model, capability gates, approvals, prompt-injection defense |
| [04-prior-art.md](docs/design/04-prior-art.md) | Survey of existing agentic security projects and frameworks |
| [05-alternatives-considered.md](docs/design/05-alternatives-considered.md) | Competing architectures and why they were rejected or partially adopted |
| [06-implementation-roadmap.md](docs/design/06-implementation-roadmap.md) | Vertical slice, milestones, week-by-week plan |
| [07-evaluation-plan.md](docs/design/07-evaluation-plan.md) | Lab targets, ground truth, metrics, ablations, injections |
| [08-local-first-memory-and-routing.md](docs/design/08-local-first-memory-and-routing.md) | Local model contract, memory lifecycle, multi-provider necessity gate, v2 token optimizer |
| [09-agentic-chat.md](docs/design/09-agentic-chat.md) | Laravel chat agent: LLM tool loop over the harness, findings archive and NVD; trust boundaries |
| [10-three-layer-ai-pipeline.md](docs/design/10-three-layer-ai-pipeline.md) | AEGIS pipeline: Layer 1 SIEM ingest, Layer 2 evidence-backed investigation, Layer 3 governance-gated escalation |
| [10-local-realtime-monitor.md](docs/design/10-local-realtime-monitor.md) | Layer 1 detail: real-time collector, inline rules, SQLite WAL/FTS5 store, `log.query` provider |
| [auth-and-ai-governance.md](docs/design/auth-and-ai-governance.md) | Authentication, per-user authorization, ingest tokens, server ownership, approval and AI governance rules |
| [ui-design-system.md](docs/design/ui-design-system.md) | AEGIS interface design system (with `specimen.html` and `contrast_check.py`) |
| [decisions.md](docs/design/decisions.md) | ADR log — numbered decisions (D1–D34) with status |
| [docs/contracts/](docs/contracts) | Frozen `siem_alert_v1` and `investigation_result_v1` JSON schemas and examples |

## Headline decisions

1. **Local-first model execution.** The default planner runs on a local inference endpoint.
   Remote model adapters are opt-in and may never receive evidence or memory implicitly.
2. **Deterministic spine, probabilistic brain.** The run is a state machine; the model
   proposes typed capability needs, while the harness owns execution, policy, budgets and state.
3. **Memory is context, never evidence.** `MEMORY.md` is bounded active memory; stable baseline
   memory and long-lived memory are stored separately. Findings still require artifact-backed
   evidence from the current investigation.
4. **Providers are selected by necessity.** A capability request is satisfied by the minimum
   sufficient set of native tools/MCP providers. Multiple providers require a recorded reason
   such as coverage, conflict resolution, independent verification, or failure fallback.
5. **Tool output never reaches the model wholesale.** Outputs become content-addressed
   artifacts; only deterministic rollups and bounded evidence spans enter context.
6. **Vulnerability mapping is deterministic.** CPE normalization plus offline version-range
   matching against snapshot-stamped vulnerability data decides candidate CVEs.
7. **Scope is structural.** Capability grants derive from an authorization record; out-of-scope
   destinations are unreachable, not merely discouraged.
8. **Every run is replayable.** Append-only, hash-chained events plus recorded model/provider
   responses reproduce structured state without re-touching the network.
9. **Token optimization is staged.** v1 uses hard budgets, fixed context tiers, caching and the
   provider necessity gate. A dynamic Token Optimizer is a version-two subsystem, not a v1
   dependency.
10. **No LLM in the alert hot path.** Layer 1 detects with deterministic inline rules; Layer 2 is
    started per alert by a deduplicated queue, with no separate LLM triage call (D28).
11. **Remote models are allowed, but redacted.** Local (Ollama), the Senopati gateway and BYOK
    OpenAI-compatible endpoints are supported; every remote call goes through
    `redact_for_egress` (K1), and API keys travel only by environment variable (D29).
12. **Containment needs the owner; hardening is advice.** Tier 2 reversible actions run only after
    a hash-bound, expiring owner approval, and are currently **simulated** (`LocalReversibleAdapter`
    only builds command previews and writes marker files; it blocks nothing real — #78); Tier 3
    host-wide changes have no execution path. High and critical alerts are never auto-closed (D30,
    D31).
13. **Everything is per user.** Servers, alerts, chat sessions, runs and findings are isolated by
    `user_id`; cross-account access returns `404` (D33).

## Layout

The repository holds two applications that talk over a frozen JSON contract, plus what they share:

```text
README.md, Makefile       entry points (`make help`)
.github/
  workflows/ci.yml        merge gate: Python (ruff + pytest), Python 3.13, Contracts, Laravel
                          (Pint + Vite build + PHPUnit), Docker image, Package, install on
                          Linux/macOS/Windows
  workflows/release.yml   v* tags: reuse CI's checked wheel and publish a GitHub release
  workflows/audit.yml     report-only pip-audit, composer audit and npm audit
  workflows/lab-smoke.yml build and boot the lab, check isolation, banners and logs, replay the
                          SIEM fixtures against it and check the collector's alerts
  dependabot.yml          grouped updates for actions, pip, composer and npm
scripts/setup.py          one-command setup for the whole stack
compose.yaml              the app stack in Docker: web, queue, scheduler, SIEM collector (`make app-up`)
docker/                   its image (Dockerfile), role entrypoint and lab bootstrap script
docs/
  QUICKSTART.md           cross-platform first run
  contracts/              siem_alert_v1 and investigation_result_v1 JSON schemas + examples
  design/                 the design plan, decisions (D1–D34), UI design system and specimen
  dev/                    implementation notes, the interface contract, audits
lab/                      sshd, nginx, DVWA and Juice Shop targets on an internal, egress-free network;
                          siem-replay/ holds the Lab smoke attack scripts and alert check

harness/                  Python: Layer 1 SIEM + Layer 2 investigation + Layer 3 escalation
  pyproject.toml          package metadata; `harness` console entry point
  MEMORY.md, memory/      bounded active working memory and the curated baseline
  config/                 shipped MCP server configuration and the Layer 1 example config
  mcp_servers/            bundled MCP servers (asset inventory)
  scripts/                scope keypair generation and signing (`python -m scripts.<name>`)
  eval/                   scenarios, ground truth, metrics, runner
  tests/                  pytest suite, fixtures (also replayed by web/ tests), dashboard node test
  src/harness/
    siem/                 Layer 1: collectors, normalizer, inline rules, SQLite store, ingest (#8)
    runtime/              FSM, investigation loop, run assembly, replay and verification
    llm/                  local-first model clients, prompts, schemas, the scripted planner
    policy/               signed scope, capability grants, allow/ask/deny engine, taint, egress
    providers/            capability registry, necessity gate, router, native and MCP adapters
    parsers/              deterministic readers for nmap XML, auth logs, access logs, MCP JSON
    analysers/            rule engine, offline CVE matching, cross-provider correlator
    findings/             finding construction and the provenance validator
    escalation/           Layer 3: action proposals, governance bridge, incident handler (#13)
    memory/ context/ report/ skills/ web/

web/                      Laravel: operator UI, alert ingest/approval API, chat agent
  app/
    Agent/                chat agent loop, tools, and the bridge that runs the Python harness
                          (Harness/RunOwnership records which user owns each run)
    Console/Commands/     aegis:server-register, aegis:ingest-token, aegis:ingest-token-revoke,
                          aegis:servers-reverify
    Contracts/            SiemAlertV1 and InvestigationResultV1 DTOs
    Http/Controllers/     chat, investigations, profile, Api/{AlertIngest,ActionApproval,Server,IngestToken,AuditLog}Controller
    Http/Middleware/      SecurityHeaders (CSP nonce, X-Frame-Options, HSTS)
    Jobs/                 ProcessSecurityAlertJob (Layer 2, #11), ExecuteApprovedActionJob (Layer 3, #13),
                          RollbackExecutedActionJob (TTL rollback, #49)
    Models/               User, ChatSession, ChatMessage, ToolExecutionLog, Server, IngestToken,
                          SecurityAlert, ActionApproval, InvestigationRun, AuditLog, ...
    Policies/             ServerPolicy, SecurityAlertPolicy, ActionApprovalPolicy, ChatSessionPolicy, AuditLogPolicy
    Security/             IngestRequestVerifier, ActionApprovalService, ServerOwnershipVerifier,
                          ScopeMinter, Ed25519ScopeSigner
    Services/             ActionExecutionService: Tier 2 allowlist, HMAC signing, expiry and receipts
    Support/Audit.php     audit log writer
  config/agent.php        LLM gateway and harness location (defaults to ../harness)
  database/               migrations, factories, seeders
  resources/views/        Blade views (landing, chat, investigations, auth, profile)
  routes/                 web.php, auth.php, api.php (alerts, approvals, servers, tokens, audit-logs), console.php
  tests/                  PHPUnit feature tests
```
