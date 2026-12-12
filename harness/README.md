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
