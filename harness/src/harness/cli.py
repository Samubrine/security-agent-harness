"""Command line interface.

The CLI is deliberately thin: it parses arguments, calls the runner, and prints. Anything that
looks like a decision belongs in the spine, where it can be tested without a terminal.
"""

from __future__ import annotations

import os
import json
import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from harness import __version__
from harness.errors import HarnessError
from harness.runtime.replay import Replayer
from harness.runtime.runner import RunRequest, execute_run
from harness.config import (
    get_config_path,
    load_user_config,
    save_user_config,
)
from harness.mcp_config import (
    MCPServerEntry,
    add_mcp_server,
    remove_mcp_server,
    toggle_mcp_server,
)
from harness.tui import InteractiveSession, ensure_dev_bootstrap, start_tui

app = typer.Typer(
    add_completion=False,
    help="Local-first agentic security investigation harness.",
    no_args_is_help=True,
)
scope_app = typer.Typer(help="Sign and verify scope authorisation records.", no_args_is_help=True)
app.add_typer(scope_app, name="scope")

mcp_app = typer.Typer(help="Manage Model Context Protocol (MCP) servers.", no_args_is_help=True)
app.add_typer(mcp_app, name="mcp")

config_app = typer.Typer(help="Inspect and update user preferences.", no_args_is_help=True)
app.add_typer(config_app, name="config")

from harness.siem.cli import siem_app  # noqa: E402 - sub-app registration

app.add_typer(siem_app, name="siem")

if sys.platform == "win32":
    try:
        if sys.stdout and hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        if sys.stderr and hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

console = Console(highlight=False)

DEFAULT_SCOPE = Path("tests/fixtures/scope/lab_scope.json")


def _repo_root() -> Path:
    return Path.cwd()


def _workspace_root() -> Path:
    """Where a run keeps MEMORY.md and memory/: HARNESS_ROOT when set (evaluations and tests point it
    at a scratch workspace so they never rewrite the repository's own memory), else the cwd."""
    override = os.environ.get("HARNESS_ROOT", "").strip()
    return Path(override) if override else Path.cwd()


@app.command()
def run(
    objective: Annotated[str, typer.Option("--objective", "-o", help="What to investigate.")],
    skill: Annotated[str, typer.Option("--skill", "-s", help="Skill name, e.g. port_scan.")] = "port_scan",
    scope: Annotated[Path, typer.Option("--scope", help="Signed scope record.")] = DEFAULT_SCOPE,
    public_key: Annotated[Path | None, typer.Option("--public-key", help="Ed25519 public key for the scope record.")] = None,
    dev_embedded_key: Annotated[
        bool,
        typer.Option(
            "--dev-embedded-key",
            help="Verify the scope against the key embedded in the record itself (development only).",
        ),
    ] = False,
    target: Annotated[str | None, typer.Option("--target", help="Scope alias to investigate.")] = None,
    model_backend: Annotated[str, typer.Option("--model-backend", help="scripted | ollama | openai | replay")] = "scripted",
    model: Annotated[str, typer.Option("--model", help="Model id for the chosen backend.")] = "scripted-planner",
    endpoint: Annotated[str | None, typer.Option("--endpoint", help="Local model endpoint.")] = None,
    approvals: Annotated[str, typer.Option("--approvals", help="deny | approve | scripted")] = "deny",
    approval_answers: Annotated[
        str | None,
        typer.Option("--approval-answers", help="With --approvals scripted: comma-separated yes/no, one per approval request in order."),
    ] = None,
    strict: Annotated[bool, typer.Option("--strict", help="Ask a human before MEDIUM-risk calls as well as HIGH-risk ones.")] = False,
    mcp_config: Annotated[Path | None, typer.Option("--mcp-config", help="JSON file of MCP servers to register as providers.")] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Render intentions without executing.")] = False,
    allow_remote: Annotated[bool, typer.Option("--allow-remote-egress", help="Permit a non-loopback model endpoint.")] = False,
    api_key: Annotated[str | None, typer.Option("--api-key", help="API key for remote model authentication (or env).")] = None,
    run_id: Annotated[str | None, typer.Option("--run-id", help="Override the generated run id.")] = None,
    out: Annotated[Path | None, typer.Option("--out", help="Write the run directory exactly here instead of under runs/.")] = None,
    snapshot: Annotated[Path | None, typer.Option("--vuln-snapshot", help="Offline vulnerability snapshot.")] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Print the run summary as JSON.")] = False,
) -> None:
    """Run one investigation."""
    request = RunRequest(
        objective=objective,
        skill=skill,
        scope_path=scope,
        public_key_path=public_key,
        dev_embedded_key=dev_embedded_key,
        root=_workspace_root(),
        model_backend=model_backend,
        model_id=model,
        endpoint=endpoint,
        target_alias=target,
        approval_mode=approvals,
        approval_answers=_parse_answers(approval_answers),
        strict=strict,
        mcp_config=mcp_config,
        dry_run=dry_run,
        allow_remote=allow_remote,
        api_key=api_key,
        run_id=run_id,
        run_dir=out,
        snapshot_path=snapshot,
    )
    try:
        artifacts = execute_run(request)
    except HarnessError as exc:
        console.print(Panel.fit(f"[red]{type(exc).__name__}[/red]\n{exc}", title="run refused"))
        raise typer.Exit(code=2) from exc

    if json_output:
        console.print_json(
            json.dumps(
                {
                    "run_id": artifacts.run_id,
                    "run_dir": str(artifacts.run_dir),
                    "status": artifacts.summary.status,
                    "steps": artifacts.summary.steps,
                    "provider_calls": artifacts.summary.provider_calls,
                    "findings": artifacts.summary.findings,
                    "gaps": artifacts.summary.gaps,
                    "stop_reason": artifacts.stop_reason,
                }
            )
        )
        return

    table = Table(title=f"run {artifacts.run_id}", show_header=False)
    table.add_row("status", artifacts.summary.status)
    table.add_row("steps", str(artifacts.summary.steps))
    table.add_row("provider calls", str(artifacts.summary.provider_calls))
    table.add_row("findings", str(artifacts.summary.findings))
    table.add_row("gaps", str(artifacts.summary.gaps))
    if artifacts.stop_reason:
        table.add_row("stopped because", artifacts.stop_reason)
    table.add_row("report", str(artifacts.report_markdown))
    console.print(table)


def _parse_answers(raw: str | None) -> tuple[bool, ...]:
    if not raw:
        return ()
    answers: list[bool] = []
    for word in raw.split(","):
        word = word.strip().lower()
        if word in {"yes", "y", "true", "1", "approve", "approved"}:
            answers.append(True)
        elif word in {"no", "n", "false", "0", "deny", "denied", "decline", "declined"}:
            answers.append(False)
        else:
            raise typer.BadParameter(f"approval answer {word!r} is not yes or no", param_hint="--approval-answers")
    return tuple(answers)


@app.command("investigate-alert")
def investigate_alert_cmd(
    alert_file: Annotated[Path, typer.Option("--alert-file", help="Path to inbound siem_alert_v1 JSON file.")],
    scope: Annotated[Path, typer.Option("--scope", help="Signed Ed25519 scope record.")] = DEFAULT_SCOPE,
    public_key: Annotated[Path | None, typer.Option("--public-key", help="Ed25519 public key trust anchor.")] = None,
    dev_embedded_key: Annotated[
        bool,
        typer.Option("--dev-embedded-key", help="Development only: verify scope against its embedded key."),
    ] = False,
    provider_mode: Annotated[
        str,
        typer.Option("--provider-mode", help="live (default for SIEM) | fixture | auto"),
    ] = "live",
    model_backend: Annotated[
        str,
        typer.Option("--model-backend", help="scripted | ollama | openai | deepseek | openrouter | groq | replay"),
    ] = "scripted",
    model: Annotated[str, typer.Option("--model", help="Model id for the chosen backend.")] = "scripted-planner",
    endpoint: Annotated[str | None, typer.Option("--endpoint", help="LLM endpoint URL (Ollama, Senopati, BYOK).")] = None,
    allow_remote: Annotated[
        bool,
        typer.Option("--allow-remote-egress", help="Permit a non-loopback model endpoint (enforces K1 redact_for_egress)."),
    ] = False,
    strict: Annotated[
        bool,
        typer.Option("--strict/--no-strict", help="Ask before MEDIUM-risk calls as well as HIGH-risk ones."),
    ] = True,
    mcp_config: Annotated[Path | None, typer.Option("--mcp-config", help="JSON file of MCP servers to register.")] = None,
    out: Annotated[Path | None, typer.Option("--out", help="Write the run directory here instead of under runs/.")] = None,
    run_id: Annotated[str | None, typer.Option("--run-id", help="Override the generated run id.")] = None,
    snapshot: Annotated[Path | None, typer.Option("--vuln-snapshot", help="Offline vulnerability snapshot JSON.")] = None,
    log_root: Annotated[Path | None, typer.Option("--log-root", help="Override log directory for LogFileProvider.")] = None,
    events_db: Annotated[Path | None, typer.Option("--events-db", help="Layer 1 SQLite events DB for log.query.")] = None,
    triage_queue_db: Annotated[
        Path | None,
        typer.Option("--triage-queue-db", help="Optional SQLite DB for serial deduplicated triage queueing."),
    ] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Print the validated investigation_result_v1 JSON.")] = False,
) -> None:
    """Run the Layer 2 alert-driven investigation & filtering pipeline (emits investigation_result_v1)."""
    from harness.escalation.models import SiemAlertPayload
    from harness.escalation.router import AlertTriageQueue
    from harness.findings.filter import investigate_alert

    try:
        raw_alert = json.loads(Path(alert_file).read_text(encoding="utf-8"))
        alert = SiemAlertPayload.model_validate(raw_alert)
    except Exception as exc:  # noqa: BLE001
        console.print(Panel.fit(f"[red]Invalid alert file[/red]\n{exc}", title="investigate-alert failed"))
        raise typer.Exit(code=2) from exc

    queue = AlertTriageQueue(triage_queue_db) if triage_queue_db is not None else None
    result = investigate_alert(
        alert,
        scope_path=scope,
        public_key_path=public_key,
        dev_embedded_key=dev_embedded_key,
        root=_workspace_root(),
        run_dir=out,
        run_id=run_id,
        provider_mode=provider_mode,
        model_backend=model_backend,
        model_id=model,
        endpoint=endpoint,
        allow_remote=allow_remote,
        # SVC-01: API keys come strictly from HARNESS_MODEL_API_KEY env var, never CLI flags.
        api_key=None,
        strict=strict,
        mcp_config=mcp_config,
        snapshot_path=snapshot,
        log_root=log_root,
        events_db_path=events_db,
        triage_queue=queue,
    )

    payload_json = result.model_dump_json(indent=2)
    if json_output:
        sys.stdout.write(payload_json + "\n")
        sys.stdout.flush()
    else:
        table = Table(title=f"alert {result.alert_id}", show_header=False)
        table.add_row("pipeline_status", result.pipeline_status)
        if result.investigation:
            table.add_row("run_id", result.investigation.run_id)
            table.add_row("disposition", result.investigation.disposition)
            table.add_row("findings", str(len(result.investigation.findings)))
        if result.escalation:
            table.add_row("governance_mode", result.escalation.governance_mode)
            table.add_row("actions", str(len(result.escalation.proposed_actions)))
        if result.error:
            table.add_row("error", result.error)
        console.print(table)

    if result.pipeline_status == "failed":
        raise typer.Exit(code=2)


def _parse_csv_option(values: list[str] | None) -> list[str] | None:
    """Parse repeatable and/or comma-separated CLI string values, returning None when omitted."""
    if values is None:
        return None
    parsed: list[str] = []
    for raw in values:
        for part in raw.split(","):
            item = part.strip()
            if item and item not in parsed:
                parsed.append(item)
    return parsed


@app.command("execute-action")
def execute_action_cmd(
    action_file: Annotated[Path, typer.Option("--action-file", help="Path to ProposedAction JSON file.")],
    approval_file: Annotated[Path, typer.Option("--approval-file", help="Path to ApprovalRecord JSON file.")],
    scope: Annotated[Path, typer.Option("--scope", help="Signed Ed25519 scope record.")] = DEFAULT_SCOPE,
    public_key: Annotated[
        Path | None, typer.Option("--public-key", help="Ed25519 public key trust anchor.")
    ] = None,
    dev_embedded_key: Annotated[
        bool,
        typer.Option("--dev-embedded-key", help="Development only: verify scope against its embedded key."),
    ] = False,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run/--no-dry-run", help="Preview reversible execution without applying local state."),
    ] = True,
    state_dir: Annotated[
        Path | None,
        typer.Option("--state-dir", help="Optional local state directory for reversible containment markers."),
    ] = None,
    owner_allowlist: Annotated[
        list[str] | None,
        typer.Option(
            "--owner-allowlist",
            help="Repeatable or comma-separated Owner allowlist IPs that must never be blocked.",
        ),
    ] = None,
    evidence_ips: Annotated[
        list[str] | None,
        typer.Option(
            "--evidence-ips",
            help="Repeatable or comma-separated verified current-run evidence IPs (GOV-04 / T-12).",
        ),
    ] = None,
    out: Annotated[
        Path | None,
        typer.Option("--out", help="Optional path to write the ActionExecutionReceipt JSON."),
    ] = None,
    json_output: Annotated[
        bool, typer.Option("--json", help="Print the immutable ActionExecutionReceipt JSON.")
    ] = False,
) -> None:
    """Execute an Owner-approved Tier 2 reversible containment action (hard-refuses Tier 3 / T-09)."""
    from harness.escalation.executors import (
        ApprovalRecord,
        LocalReversibleAdapter,
        execute_approved_action,
    )
    from harness.escalation.models import ProposedAction
    from harness.util import atomic_write_json, read_json

    try:
        action = ProposedAction.model_validate(read_json(action_file))
        approval = ApprovalRecord.model_validate(read_json(approval_file))
    except Exception as exc:  # noqa: BLE001
        err_payload = {"error": f"invalid action or approval JSON: {exc}", "status": "denied"}
        if json_output:
            sys.stdout.write(json.dumps(err_payload, indent=2) + "\n")
            sys.stdout.flush()
        else:
            console.print(f"[red]error:[/red] {err_payload['error']}")
        raise typer.Exit(code=2) from exc

    adapter = LocalReversibleAdapter(state_dir=state_dir)
    receipt = execute_approved_action(
        action,
        approval,
        scope_path=scope,
        public_key_path=public_key,
        dev_embedded_key=dev_embedded_key,
        evidence_ips=_parse_csv_option(evidence_ips) if evidence_ips is not None else [],  # GOV-04: omitted != unchecked
        owner_allowlist=_parse_csv_option(owner_allowlist),
        dry_run=dry_run,
        adapter=adapter,
    )
    if out is not None:
        atomic_write_json(out, receipt.model_dump(mode="json"))

    if json_output:
        sys.stdout.write(receipt.model_dump_json(indent=2) + "\n")
        sys.stdout.flush()
    else:
        table = Table(title=f"execute-action {receipt.action_id}", show_header=False)
        table.add_row("receipt_id", receipt.receipt_id)
        table.add_row("status", receipt.status)
        table.add_row("policy_verdict", receipt.policy_verdict)
        table.add_row("template_id", receipt.template_id)
        table.add_row("output_summary", receipt.output_summary)
        console.print(table)

    if receipt.status != "executed":
        raise typer.Exit(code=2)


@app.command("rollback-action")
def rollback_action_cmd(
    receipt_file: Annotated[Path, typer.Option("--receipt-file", help="Path to ActionExecutionReceipt JSON file.")],
    scope: Annotated[Path, typer.Option("--scope", help="Signed Ed25519 scope record.")] = DEFAULT_SCOPE,
    public_key: Annotated[
        Path | None, typer.Option("--public-key", help="Ed25519 public key trust anchor.")
    ] = None,
    dev_embedded_key: Annotated[
        bool,
        typer.Option("--dev-embedded-key", help="Development only: verify scope against its embedded key."),
    ] = False,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run/--no-dry-run", help="Preview rollback without modifying local state."),
    ] = True,
    state_dir: Annotated[
        Path | None,
        typer.Option("--state-dir", help="Optional local state directory for rollback markers."),
    ] = None,
    out: Annotated[
        Path | None,
        typer.Option("--out", help="Optional path to write the RollbackReceipt JSON."),
    ] = None,
    json_output: Annotated[
        bool, typer.Option("--json", help="Print the immutable RollbackReceipt JSON.")
    ] = False,
) -> None:
    """Reverse a previously executed Tier 2 action using its immutable receipt."""
    from harness.escalation.executors import (
        ActionExecutionReceipt,
        LocalReversibleAdapter,
        rollback_action,
    )
    from harness.util import atomic_write_json, read_json

    try:
        receipt = ActionExecutionReceipt.model_validate(read_json(receipt_file))
    except Exception as exc:  # noqa: BLE001
        err_payload = {"error": f"invalid receipt JSON: {exc}", "status": "denied"}
        if json_output:
            sys.stdout.write(json.dumps(err_payload, indent=2) + "\n")
            sys.stdout.flush()
        else:
            console.print(f"[red]error:[/red] {err_payload['error']}")
        raise typer.Exit(code=2) from exc

    adapter = LocalReversibleAdapter(state_dir=state_dir)
    rb_receipt = rollback_action(
        receipt,
        scope_path=scope,
        public_key_path=public_key,
        dev_embedded_key=dev_embedded_key,
        dry_run=dry_run,
        adapter=adapter,
    )
    if out is not None:
        atomic_write_json(out, rb_receipt.model_dump(mode="json"))

    if json_output:
        sys.stdout.write(rb_receipt.model_dump_json(indent=2) + "\n")
        sys.stdout.flush()
    else:
        table = Table(title=f"rollback-action {rb_receipt.action_id}", show_header=False)
        table.add_row("rollback_id", rb_receipt.rollback_id)
        table.add_row("status", rb_receipt.status)
        table.add_row("rollback_action", rb_receipt.rollback_action)
        table.add_row("output_summary", rb_receipt.output_summary)
        console.print(table)

    if rb_receipt.status != "rolled_back":
        raise typer.Exit(code=2)


@app.command()
def skills(
    json_output: Annotated[bool, typer.Option("--json", help="Print the skills as JSON.")] = False,
) -> None:
    """List the available skills, with the inputs each one requires."""
    from harness.skills.loader import list_skills

    specs = list_skills()
    data = [
        {
            "name": spec.name,
            "description": spec.description,
            "inputs": {
                name: (shape if isinstance(shape, dict) else {}) for name, shape in sorted(spec.inputs.items())
            },
            "capabilities": list(spec.capabilities),
        }
        for spec in specs
    ]
    if json_output:
        console.print_json(json.dumps(data))
        return
    table = Table(title="skills")
    table.add_column("name")
    table.add_column("requires")
    table.add_column("description")
    for item in data:
        required = ", ".join(f"{k} ({v.get('type')})" for k, v in item["inputs"].items() if v.get("required"))
        table.add_row(item["name"], required or "-", item["description"])
    console.print(table)


@app.command()
def verify(
    run_dir: Annotated[Path, typer.Argument(help="A finished run directory.")],
    json_output: Annotated[bool, typer.Option("--json", help="Print the audit as JSON.")] = False,
) -> None:
    """Audit a run's reference graph: executions, decisions, grants, observations, findings.

    `harness replay` answers "do this run's own claims hold together?"; this answers "does anything it
    names actually exist?". Until v1.2 the second question was only answerable from code -
    `runtime.verify.audit_run_dir` had no caller outside the tests - so a run directory with a
    dangling decision or grant reference could be read, replayed and reported on without anyone being
    told (K2).
    """
    from harness.runtime.verify import audit_run_dir

    audit = audit_run_dir(run_dir)
    if json_output:
        console.print_json(json.dumps(audit.model_dump(mode="json")))
    else:
        colour = "green" if audit.ok else "red"
        checked = ", ".join(f"{name}={count}" for name, count in sorted(audit.checked.items()))
        console.print(f"[{colour}]run {audit.run_id}: {'ok' if audit.ok else 'problems'}[/{colour}]")
        if checked:
            console.print(f"  checked: {checked}")
        for issue in audit.issues:
            style = "red" if issue.severity == "error" else "yellow"
            console.print(f"  [{style}]{issue.severity}:[/{style}] {issue.code} {issue.subject}: {issue.detail}")
    if not audit.ok:
        raise typer.Exit(code=1)


@app.command()
def replay(
    run_dir: Annotated[Path, typer.Argument(help="A finished run directory.")],
    json_output: Annotated[bool, typer.Option("--json", help="Print the replay report as JSON.")] = False,
) -> None:
    """Re-derive a recorded run without touching the network."""
    replayer = Replayer(run_dir)
    report = replayer.report()
    if json_output:
        console.print_json(json.dumps(report))
    else:
        colour = "green" if report["verified"] else "red"
        console.print(f"[{colour}]verified={report['verified']}[/{colour}] events={report['event_count']} "
                      f"observations={report['observation_count']} findings={report['finding_count']}")
        for problem in report["problems"]:
            console.print(f"  [red]problem:[/red] {problem}")
    if not report["verified"]:
        raise typer.Exit(code=1)


@app.command()
def doctor() -> None:
    """Check that this machine can run the harness, and report what is missing."""
    import shutil
    import sqlite3

    checks: list[tuple[str, str, str]] = []
    checks.append(("python", sys.version.split()[0], "ok" if sys.version_info >= (3, 12) else "too old"))
    for module in ("pydantic", "lxml", "cryptography", "httpx", "yaml", "jinja2", "typer"):
        try:
            __import__(module)
            checks.append((module, "installed", "ok"))
        except ImportError:
            checks.append((module, "missing", "run: make install"))
    try:
        con = sqlite3.connect(":memory:")
        con.execute("create virtual table t using fts5(x)")
        checks.append(("sqlite fts5", sqlite3.sqlite_version, "ok"))
    except Exception as exc:  # noqa: BLE001
        checks.append(("sqlite fts5", "unavailable", str(exc)))
    checks.append(("nmap", shutil.which("nmap") or "absent", "ok" if shutil.which("nmap") else "optional: the synthetic provider is used instead"))
    checks.append(("docker", shutil.which("docker") or "absent", "ok" if shutil.which("docker") else "optional: needed only for make lab-up"))
    scope = DEFAULT_SCOPE
    checks.append(("lab scope", str(scope), "ok" if scope.exists() else "missing"))

    table = Table(title=f"harness {__version__} doctor")
    table.add_column("check")
    table.add_column("value")
    table.add_column("note")
    for name, value, note in checks:
        table.add_row(name, value, note)
    console.print(table)


@scope_app.command("sign")
def scope_sign(
    scope: Annotated[Path, typer.Argument(help="Unsigned scope record to sign.")],
    private_key: Annotated[Path, typer.Option("--private-key", help="Ed25519 private key, outside the repo.")],
    output: Annotated[Path | None, typer.Option("--out", help="Where to write the signed record.")] = None,
) -> None:
    """Attach an Ed25519 signature to a scope record."""
    from harness.policy.scope import key_protection, sign_scope
    from harness.util import read_json

    from harness.models import ScopeFile

    unsigned = ScopeFile.model_validate(read_json(scope))
    signed = sign_scope(unsigned, private_key)
    destination = output or scope
    from harness.util import atomic_write_json

    atomic_write_json(destination, signed.model_dump(mode="json"))
    console.print(f"signed [bold]{destination}[/bold] with key {private_key}")
    # What protects the key that just signed, asked of the platform: "signed" says nothing about
    # whether anyone else on the machine can sign with the same key.
    protection = key_protection(private_key)
    console.print(f"private key protection: {protection}")
    if protection == "none":
        console.print(
            "[yellow]warning[/yellow] this platform does not restrict the key to your account; "
            "anyone who can read it can sign scope records"
        )


@scope_app.command("verify")
def scope_verify(
    scope: Annotated[Path, typer.Argument(help="Scope record to verify.")],
    public_key: Annotated[Path, typer.Option("--public-key", help="Ed25519 public key.")],
) -> None:
    """Verify a scope signature and its validity window."""
    from harness.policy.scope import load_scope

    loaded = load_scope(scope, public_key_path=public_key)
    console.print(f"[green]verified[/green] {loaded.scope_id} by {loaded.authorized_by}")
    console.print(f"window {loaded.window.from_at} .. {loaded.window.to}")
    console.print(f"aliases {sorted(loaded.aliases)}")


@app.command("memory")
def memory_show(
    root: Annotated[Path, typer.Option("--root", help="Repository root holding MEMORY.md.")] = Path("."),
) -> None:
    """Show the bounded active memory and what long-lived memory holds."""
    from harness.memory.index import LongTermIndex
    from harness.memory.manager import MemoryManager

    manager = MemoryManager(root)
    active = manager.load_active()
    console.print(Panel(active.strip() or "(empty)", title="MEMORY.md (active)"))
    index_path = Path(root) / "memory" / "long_term" / "index.sqlite"
    if not index_path.exists():
        console.print("no long-lived memory index yet")
        return
    with LongTermIndex(index_path) as long_term:
        entries = long_term.all()
    table = Table(title=f"long-lived memory ({len(entries)} entries)")
    for column in ("id", "kind", "confidence", "summary"):
        table.add_column(column)
    for entry in entries:
        table.add_row(entry.id, entry.kind, entry.confidence, entry.summary[:80])
    console.print(table)


@app.command("eval")
def eval_run(
    scenario: Annotated[
        list[str] | None, typer.Option("--scenario", help="Scenario id; repeatable. Omit for all.")
    ] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Print the commands without running them.")] = False,
    scope: Annotated[Path | None, typer.Option("--scope", help="Signed scope record for every scenario.")] = None,
    public_key: Annotated[Path | None, typer.Option("--public-key", help="Key that signed the scope record.")] = None,
    results_dir: Annotated[Path | None, typer.Option("--results-dir", help="Where metrics and run directories are written.")] = None,
) -> None:
    """Run the evaluation scenarios and print the metrics table."""
    # `eval/` is a repository package, not part of the installed `harness` distribution, so it is
    # importable only when the repository root is on sys.path - which is how `python -m eval.runner`
    # finds it too. `harness eval` used to raise ImportError for every caller for want of this line.
    root = _repo_root()
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    try:
        from eval.runner import main as eval_main
    except ImportError as exc:
        console.print(f"[red]eval harness not available:[/red] {exc}")
        raise typer.Exit(code=3) from exc

    argv: list[str] = []
    for name in scenario or ():
        argv += ["--scenario", name]
    if scope is not None:
        argv += ["--scope", str(scope)]
    if public_key is not None:
        argv += ["--public-key", str(public_key)]
    if results_dir is not None:
        argv += ["--results-dir", str(results_dir)]
    if dry_run:
        argv.append("--dry-run")
    # `eval.runner.main` takes argv. The old call passed `scenario=`/`dry_run=` keywords, which is
    # a TypeError the CLI surfaced as a traceback rather than a run.
    raise typer.Exit(code=eval_main(argv))


@app.command("interactive")
def interactive_cmd() -> None:
    """Launch the interactive terminal user interface."""
    start_tui()


@app.command("chat")
def chat_cmd() -> None:
    """Alias for interactive terminal session."""
    start_tui()


@app.command("init")
def init_cmd() -> None:
    """Initialize development authority keys and lab scope in ~/.config/security-agent-harness."""
    scope_path, pub_path = ensure_dev_bootstrap()
    console.print("[bold green][OK] Initialized authority keys and scope[/bold green]")
    console.print(f"  Scope: [bold]{scope_path}[/bold]")
    console.print(f"  Public key: [bold]{pub_path}[/bold]")


@app.command("tools")
def tools_cmd() -> None:
    """List all security capabilities, registered providers, trust classes and risk."""
    session = InteractiveSession(console)
    session.cmd_tools()


@mcp_app.command("list")
def mcp_list() -> None:
    """List configured MCP servers."""
    session = InteractiveSession(console)
    session.cmd_mcp("list")


@mcp_app.command("add")
def mcp_add(
    name: Annotated[str, typer.Argument(help="Server name")],
    command: Annotated[str, typer.Argument(help="Executable command")],
    args: Annotated[list[str] | None, typer.Argument(help="Command arguments")] = None,
) -> None:
    """Add a new MCP server."""
    add_mcp_server(MCPServerEntry(name=name, command=command, args=args or []))
    console.print(f"[green][OK] Added MCP server '{name}'[/green]")


@mcp_app.command("remove")
def mcp_remove(name: Annotated[str, typer.Argument(help="Server name to remove")]) -> None:
    """Remove a configured MCP server."""
    if remove_mcp_server(name):
        console.print(f"[green][OK] Removed MCP server '{name}'[/green]")
    else:
        console.print(f"[yellow]MCP server '{name}' not found[/yellow]")


@mcp_app.command("toggle")
def mcp_toggle(
    name: Annotated[str, typer.Argument(help="Server name")],
    enable: Annotated[bool, typer.Option("--enable/--disable", help="Enable or disable")] = True,
) -> None:
    """Enable or disable an MCP server."""
    if toggle_mcp_server(name, enable):
        console.print(f"[green][OK] Set '{name}' enabled={enable}[/green]")
    else:
        console.print(f"[yellow]MCP server '{name}' not found[/yellow]")


@config_app.command("show")
def config_show() -> None:
    """Display current persistent configuration."""
    cfg = load_user_config()
    console.print(f"[bold]Configuration file:[/bold] {get_config_path()}")
    table = Table(title="Harness User Configuration", border_style="cyan")
    table.add_column("Key", style="bold cyan")
    table.add_column("Value")
    for k, v in sorted(cfg.model_dump().items()):
        if k == "api_keys":
            masked = {bk: (val[:3] + "..." + val[-3:] if len(val) > 6 else "***") for bk, val in v.items()}
            table.add_row(k, json.dumps(masked))
        else:
            table.add_row(k, str(v) if v is not None else "(none)")
    console.print(table)


@config_app.command("set")
def config_set(
    key: Annotated[str, typer.Argument(help="Configuration field name")],
    value: Annotated[str, typer.Argument(help="New value")],
) -> None:
    """Set a configuration value in ~/.config/security-agent-harness/config.json."""
    cfg = load_user_config()
    if not hasattr(cfg, key):
        console.print(f"[red]Unknown configuration key '{key}'[/red]")
        raise typer.Exit(code=1)
    field_type = type(getattr(cfg, key))
    if field_type is bool:
        parsed_val = value.lower() in {"true", "1", "yes"}
    else:
        parsed_val = value
    setattr(cfg, key, parsed_val)
    save_user_config(cfg)
    console.print(f"[green][OK] Set '{key}' = {parsed_val}[/green]")


@app.command()
def schemas(
    dest: Annotated[Path, typer.Option("--out", help="Directory for exported JSON Schemas.")] = Path("schemas"),
) -> None:
    """Export the structured contracts as JSON Schema."""
    from harness.llm.schemas import export_schemas

    written = export_schemas(dest)
    for name, path in sorted(written.items()):
        console.print(f"{name}: {path}")


def main() -> None:  # pragma: no cover - console entry point
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
