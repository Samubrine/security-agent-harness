# security-agent-harness (Python)

The AEGIS investigation harness: Layer 1 (real-time SIEM collector), Layer 2 (alert-driven
investigation and evidence-backed filtering) and Layer 3 (governance-gated escalation). The
Laravel web app in [`../web`](../web) calls it as a subprocess.

See the repository [README](../README.md) for the full overview and
[`../docs/design/`](../docs/design) for the design.

```bash
cd harness
python -m venv .venv && .venv/bin/pip install -e ".[dev]"   # Windows: .venv\Scripts\pip
python -m pytest                                            # unit, contract and scenario tests
harness --help
```

## Layout

```text
pyproject.toml        package metadata; `harness` console entry point
MEMORY.md, memory/    active working memory and the curated baseline
config/               shipped MCP server configuration (mcp_servers.json)
mcp_servers/          bundled MCP servers (asset inventory)
scripts/              scope keypair generation and signing (`python -m scripts.<name>`)
eval/                 scenarios, ground truth, metrics, runner
tests/                pytest suite, fixtures, and the dashboard's node test
src/harness/
  siem/               Layer 1: collectors, normalizer, inline rules, SQLite store, ingest (#8)
  runtime/            FSM, investigation loop, run assembly, replay and verification
  llm/                model clients, prompts, schemas, the scripted planner
  policy/             signed scope, capability grants, allow/ask/deny engine, taint, egress
  providers/          capability registry, necessity gate, router, native and MCP adapters
  parsers/            nmap XML, auth logs, access logs, MCP JSON
  analysers/          rule engine, offline CVE matching, cross-provider correlator
  findings/           finding construction and the provenance validator
  escalation/         Layer 3: action proposals, governance bridge, incident handler (#13)
  memory/  context/  report/  skills/  web/
```

## Layer 1: real-time SIEM (`harness siem`)

Zero-LLM collector and inline detector (issue #8, design
[`10-local-realtime-monitor.md`](../docs/design/10-local-realtime-monitor.md)). Collectors tail log
files (saved cursor + rotation), poll `docker logs` for DVWA / Juice Shop / user containers, and
snapshot containers and listening ports. Each line is decoded into an ECS-subset event (raw-record
SHA-256, T2/T3 labels), run through the rules in
[`src/harness/siem/rules.yaml`](src/harness/siem/rules.yaml) (single-event, sliding window, sequence,
baseline drift, dedup/suppression), and stored in SQLite WAL + FTS5 (`events`, `events_fts`,
`alerts`, `state`). Events, cursors, alerts and the rule checkpoint commit in one transaction, so a
restart neither loses nor duplicates a line. Queue overflow is counted, stored as a
`collector_overflow` event + `EvidenceGap`, and raises `SIEM-COLL-001`.

New alerts become `siem_alert_v1` payloads in an outbox and are posted to
`POST /api/v1/alerts/ingest` with `Authorization: Bearer`, `X-AEGIS-Timestamp` and
`X-AEGIS-Signature: v1=<hex HMAC-SHA256(secret, "<ts>.<raw body>")>`. Laravel binds each token to
one server and refuses alerts for any other `target.host_alias` (ING-02), so each alert is sent with
its own server's token and signing secret: `ingest.servers` in the config lists the aliases, read
from `AEGIS_INGEST_TOKEN_<ALIAS>` / `AEGIS_INGEST_SECRET_<ALIAS>` (e.g. `..._JUICE_SHOP`). Alerts
for an alias with no credentials wait in the outbox. A single-server collector can use
`AEGIS_INGEST_TOKEN` / `AEGIS_INGEST_SECRET` instead.

```bash
harness siem replay tests/fixtures/logs/auth.log --host lab-web-01 --format auth --log-alias lab-logs --db runs/siem.sqlite
harness siem alerts --db runs/siem.sqlite            # --json prints the siem_alert_v1 payloads
harness siem query --db runs/siem.sqlite --start 2026-09-15T00:00:00Z --end 2026-09-16T00:00:00Z --text sqlmap
harness siem flush --db runs/siem.sqlite --url http://127.0.0.1:8000/api/v1/alerts/ingest
harness siem run -c config/siem.example.yaml         # long-running collector + sender
```

`EventStore.query` (mandatory time range <= 7 days, limit <= 500, quoted FTS terms) is the bounded
read that Layer 2's `log.query` provider wraps.
