"""Run orchestration: build the spine, run it, persist everything, report.

This module is the only place that knows how the parts are assembled. Keeping assembly here means
the loop stays testable with fakes and the CLI stays a thin argument parser.
"""

from __future__ import annotations

import base64

from collections.abc import Mapping
from dataclasses import replace, dataclass, field
from pathlib import Path
from typing import Any

from harness.analysers.cve_match import VulnerabilitySnapshot
from harness.analysers.correlate import Correlator
from harness.analysers.rules import RuleEngine
from harness.artifacts import ArtifactStore, ProvenanceLog
from harness.context.builder import ContextBuilder
from harness.context.resolver import ContextResolver, ResolvedContext
from harness.errors import ConfigError
from harness.events import EventLog
from harness.llm.client import build_client
from harness.memory.index import LongTermIndex
from harness.memory.manager import MemoryManager
from harness.models import Budget, RunConfig, RunSummary, SkillSpec
from harness.parsers.registry import ParserRegistry
from harness.policy.engine import AutoApproveGate, AutoDenyGate, PolicyEngine, RecordingGate
from harness.policy.egress import assess_provider_egress, require_permitted
from harness.policy.grants import GrantBook
from harness.policy.taint import TaintTracker
from harness.providers.necessity import NecessityGate
from harness.providers.registry import ProviderRegistry
from harness.providers.router import Router
from harness.runtime.analysers import (
    MEDIA_TYPE as VULN_MEDIA_TYPE,
    PARSER_NAME as VULN_PARSER_NAME,
    CveMatcherProvider,
    parse_vulnerability_json,
)
from harness.runtime.capabilities import with_logical_capabilities
from harness.runtime.loop import InvestigationLoop
from harness.runtime.replay import ReplayWriter
from harness.tokens import BudgetGuard, TokenLedger
from harness.util import atomic_write_json, new_id, sha256_json, utcnow


@dataclass
class RunRequest:
    """Everything a caller may vary. Anything not here is frozen by design."""

    objective: str
    skill: str
    scope_path: Path
    public_key_path: Path | None = None
    #: Opt in, explicitly, to a scope record that vouches for itself with its own embedded key. Without
    #: one of `public_key_path` or this flag a run is refused: the embedded-key fallback proves
    #: internal consistency, not authorisation, and a run whose authority came from the record it is
    #: authorising is not a run under anyone's authority (R2-06).
    dev_embedded_key: bool = False
    root: Path = field(default_factory=lambda: Path.cwd())
    runs_root: Path | None = None
    #: When set, the run is written exactly here instead of under ``runs_root``. The evaluation
    #: harness drives the CLI with ``--out`` and scores the directory it named, so the run id and
    #: the directory name are allowed to differ.
    run_dir: Path | None = None
    model_backend: str = "scripted"
    model_id: str = "scripted-planner"
    endpoint: str | None = None
    target_alias: str | None = None
    approval_mode: str = "deny"
    approval_answers: tuple[bool, ...] = ()
    #: Ask a human before MEDIUM-risk calls too (the policy engine's explicit strictness). Used by
    #: the web app so that a third-party MCP server is never called without the operator's OK.
    strict: bool = False
    #: JSON file listing MCP servers to start and register as providers (providers/mcp/config.py).
    mcp_config: Path | None = None
    dry_run: bool = False
    allow_remote: bool = False
    run_id: str | None = None
    snapshot_path: Path | None = None
    fixture_root: Path | None = None
    log_root: Path | None = None
    enable_memory_curation: bool = True
    extra_providers: tuple[Any, ...] = ()
    api_key: str | None = None
    event_listener: Any = None
    #: Provider selection mode: "auto" keeps fixture+live compatibility for `harness run`,
    #: "live" omits SyntheticProvider and reads LogFileProvider from the grant's fs: root
    #: (default for SIEM `investigate-alert`), and "fixture" forces offline deterministic fixtures.
    provider_mode: str = "auto"
    #: Optional Layer 1 SIEM alert payload rendered into C4 as nonce-spotlighted T3 context.
    alert_context: dict[str, Any] | None = None
    #: Optional explicit relative log filenames to inspect under the fs: grant (validated via safe_relpath).
    log_files: tuple[str, ...] = ()
    #: Optional path to Layer 1's SQLite WAL/FTS5 events database for `log.query`.
    events_db_path: Path | None = None
    #: Optional explicit set of scope aliases to retain in the run's GrantBook (e.g. host + logs).
    grant_aliases: tuple[str, ...] = ()
    #: Optional host alias pinning ``LogQueryProvider`` during alert investigations.
    pinned_host: str | None = None

    def resolved_runs_root(self) -> Path:
        return Path(self.runs_root) if self.runs_root else Path(self.root) / "runs"


@dataclass
class RunArtifacts:
    run_id: str
    run_dir: Path
    report_markdown: Path
    report_json: Path
    summary: RunSummary
    stop_reason: str | None = None


def _budgets_for(skill: Any) -> Budget:
    budgets = Budget()
    if not skill.budget_override:
        return budgets
    allowed = {name for name in Budget.model_fields if name in skill.budget_override}
    unknown = set(skill.budget_override) - allowed
    if unknown:
        raise ConfigError(f"skill {skill.name!r} overrides unknown budgets: {sorted(unknown)}")
    merged = budgets.model_dump()
    merged.update({k: int(v) for k, v in skill.budget_override.items() if k in allowed})
    return Budget.model_validate(merged)


def _authority_for(request: RunRequest, resolved: Any) -> tuple[str, str]:
    """Which key authorised this run, and its fingerprint, or a refusal.

    `verify_scope` accepts either an operator-supplied anchor or the key embedded in the record being
    verified. The second is not authorisation - anyone who can edit the file can re-sign it with their
    own key - and nothing recorded which path was taken, so "signature verified" could not tell a run
    authorised by the operator from a run authorised by whoever wrote the file (R2-06). The anchor is
    therefore required, and the embedded-key path has to be asked for by name.
    """
    from harness.util import sha256_hex

    anchor = Path(request.public_key_path) if request.public_key_path else None
    if anchor is None:
        if not request.dev_embedded_key:
            raise ConfigError(
                "no trust anchor: pass the scope's public key, or --dev-embedded-key to run against "
                "a scope record that vouches for itself (development only; it is not authorisation)"
            )
        embedded = resolved.scope.signer_public_key
        if not embedded:
            raise ConfigError(
                "the scope record carries no embedded key either, so there is nothing to verify it "
                "against"
            )
        return "self-signed", sha256_hex(base64.b64decode(embedded))
    try:
        return "anchored", sha256_hex(anchor.read_bytes())
    except OSError as exc:
        raise ConfigError(f"scope trust anchor {anchor} could not be read: {exc}") from exc


def _approval_gate(mode: str, answers: tuple[bool, ...]) -> Any:
    if mode == "approve":
        return AutoApproveGate()
    if mode == "deny":
        return AutoDenyGate()
    if mode == "scripted":
        return RecordingGate(list(answers))
    raise ConfigError(f"unknown approval mode {mode!r}; expected deny, approve or scripted")


#: How a skill's declared input type maps onto the resource kind a grant is minted over. The design
#: (02 §13) has skills ask for a `scope_target` or a `scope_fs_target`; the scope record speaks about
#: resources. This table is the translation between the two vocabularies.
INPUT_RESOURCE_KINDS: dict[str, str] = {"scope_target": "net", "scope_fs_target": "fs"}


def _require_skill_inputs(skill: SkillSpec, grants: GrantBook) -> None:
    """Refuse a run whose skill needs something the authorised scope cannot supply.

    Every skill declares `inputs` and nothing read it (R2-24): a log-analysis run pointed at a
    network-only scope started, spent model turns and finished with a report that said the corpus was
    empty. A declaration is worth something only if the runtime checks it, and the place to check it
    is here - with the other authorisation failures, before the model is consulted. An unknown input
    type is a configuration error rather than a silently ignored field: a typo in a skill file would
    otherwise disable exactly the check the skill asked for.
    """
    available = {grant.kind for grant in grants.grants}
    missing: list[str] = []
    for name, declared in sorted(skill.inputs.items()):
        shape = declared if isinstance(declared, dict) else {}
        if not shape.get("required"):
            continue
        declared_type = str(shape.get("type") or "")
        kind = INPUT_RESOURCE_KINDS.get(declared_type)
        if kind is None:
            raise ConfigError(
                f"skill {skill.name!r} declares input {name!r} of unknown type {declared_type!r}; "
                f"known types: {', '.join(sorted(INPUT_RESOURCE_KINDS))}"
            )
        if kind not in available:
            missing.append(f"{name} ({declared_type})")
    if missing:
        raise ConfigError(
            f"skill {skill.name!r} requires {', '.join(missing)}, and no grant in the authorised "
            f"scope provides one; this run can reach: {', '.join(sorted(available)) or 'nothing'}"
        )


def _register_parsers(parsers: ParserRegistry) -> None:
    """Register the deterministic parsers. A missing implementation is a wiring bug, not a gap."""
    from harness.parsers import auth_log, nmap_xml, nginx_access
    from harness.parsers.mcp_json import MCP_MEDIA_TYPE, parse_mcp_json
    from harness.providers.log_query import (
        MEDIA_TYPE as LOG_QUERY_MEDIA_TYPE,
        PARSER_NAME as LOG_QUERY_PARSER_NAME,
        parse_log_query_json,
    )

    parsers.register("application/nmap+xml", "nmap_xml", nmap_xml.parse_nmap_xml)
    parsers.register("text/x-authlog", "auth_log", auth_log.parse_auth_log)
    parsers.register("text/x-nginx-access", "nginx_access", nginx_access.parse_nginx_access)
    parsers.register(MCP_MEDIA_TYPE, "mcp_json", parse_mcp_json)
    parsers.register(VULN_MEDIA_TYPE, VULN_PARSER_NAME, parse_vulnerability_json)
    parsers.register(LOG_QUERY_MEDIA_TYPE, LOG_QUERY_PARSER_NAME, parse_log_query_json)


def _pinned_host_for(request: RunRequest) -> str | None:
    if request.pinned_host and request.pinned_host.strip():
        return request.pinned_host.strip()
    if isinstance(request.alert_context, Mapping):
        target = request.alert_context.get("target")
        if isinstance(target, Mapping):
            host_alias = target.get("host_alias")
            if isinstance(host_alias, str) and host_alias.strip():
                return host_alias.strip()
    return None


def _build_registry(
    request: RunRequest,
    snapshot: VulnerabilitySnapshot,
    observations: Any,
    run_id: str,
) -> ProviderRegistry:
    from harness.providers.log_query import LogQueryProvider
    from harness.providers.native.logfile import LogFileProvider
    from harness.providers.native.nmap import NmapProvider
    from harness.providers.native.synthetic import SyntheticProvider

    mode = (request.provider_mode or "auto").strip().lower()
    if mode not in {"auto", "fixture", "live"}:
        raise ConfigError(f"unknown provider_mode {request.provider_mode!r}; expected auto, fixture, or live")

    fixture_root = Path(request.fixture_root) if request.fixture_root else Path(__file__).resolve().parents[3] / "tests" / "fixtures"
    fixture_log_root = Path(request.log_root) if request.log_root else fixture_root / "logs"

    registry = ProviderRegistry()
    if mode == "live":
        # Live mode never substitutes static fixture XML for a real target scan, and lets
        # LogFileProvider resolve the signed grant's fs: directory unless log_root was explicitly passed.
        registry.register(NmapProvider())
        live_log_root = Path(request.log_root) if request.log_root else None
        registry.register(LogFileProvider(root=live_log_root))
    elif mode == "fixture":
        registry.register(SyntheticProvider(fixture_root=fixture_root / "nmap"))
        registry.register(LogFileProvider(root=fixture_log_root))
    else:
        # "auto": preserves exact existing behaviour for `harness run`, tests, and eval/.
        registry.register(SyntheticProvider(fixture_root=fixture_root / "nmap"))
        registry.register(NmapProvider())
        registry.register(LogFileProvider(root=fixture_log_root))

    if request.events_db_path is not None:
        registry.register(
            LogQueryProvider(
                db_path=Path(request.events_db_path),
                pinned_host=_pinned_host_for(request),
            )
        )

    registry.register(CveMatcherProvider(snapshot=snapshot, observations=observations))
    for provider in request.extra_providers:
        registry.register(provider)
    return registry


def _persist(
    run_dir: Path,
    run_id: str,
    config: RunConfig,
    summary: RunSummary,
    state: Any,
    policy: Any = None,
) -> None:
    from harness.util import append_jsonl

    observations = [obs.model_dump(mode="json") for obs in sorted(state.observations.values(), key=lambda o: o.id)]
    _write_jsonl(run_dir / "observations.jsonl", observations)
    # The same records are written once as JSON arrays as well as once as JSONL. The JSONL files are
    # the append-only working form; the JSON arrays are what the evaluation harness and any external
    # reader consume, and keeping both means neither has to guess at the other's shape.
    atomic_write_json(run_dir / "observations.json", observations)
    _write_jsonl(run_dir / "claims.jsonl", [c.model_dump(mode="json") for c in state.claims])
    _write_jsonl(run_dir / "findings.jsonl", [])
    atomic_write_json(run_dir / "findings.json", [f.model_dump(mode="json") for f in state.findings])
    _write_jsonl(run_dir / "gaps.jsonl", [g.model_dump(mode="json") for g in state.gaps])
    _write_jsonl(
        run_dir / "provider-decisions.jsonl",
        [d.model_dump(mode="json") for d in state.decisions],
    )
    executions = [e.model_dump(mode="json") for e in state.executions]
    _write_jsonl(run_dir / "executions.jsonl", executions)
    atomic_write_json(run_dir / "executions.json", executions)
    _write_jsonl(
        run_dir / "correlations.jsonl", [c.model_dump(mode="json") for c in state.correlations]
    )
    # Policy decisions are persisted in their own right, not only as an id referenced from an
    # execution. Two reasons. Audit invariant 6: an execution's policy_decision field was
    # required but unresolvable, so nothing could catch a record citing a fabricated id. And a
    # denied decision produces no execution at all, so this file is the only place a reader can
    # learn why an action did not happen.
    policy_decisions = (
        [d.model_dump(mode="json") for d in policy.decisions()] if policy is not None else []
    )
    _write_jsonl(run_dir / "policy-decisions.jsonl", policy_decisions)
    # Conflicts that scheduled their own resolving call. Recorded separately from the decisions
    # they produced, because the interesting fact is that the harness acted on a disagreement it
    # detected itself rather than only on what the planner asked for.
    _write_jsonl(
        run_dir / "follow-ups.jsonl",
        [f.model_dump(mode="json") for f in getattr(state, "follow_ups", [])],
    )
    # Provider-call telemetry (design 08 section 9). Written in the shape the evaluation harness
    # reads, so provider efficiency and necessity precision are measured rather than asserted.
    telemetry = [
        item.model_dump(mode="json") if hasattr(item, "model_dump") else item
        for item in getattr(state, "telemetry", [])
    ]
    _write_jsonl(run_dir / "telemetry.jsonl", telemetry)
    # ``trace.jsonl`` is the run's single trace per the design's layout: prompts and provider
    # telemetry next to the token ledger. The ledger appended its own lines during the run, so the
    # provider records are appended to the same file rather than living only in telemetry.jsonl.
    if telemetry:
        for record in telemetry:
            append_jsonl(run_dir / "trace.jsonl", record)
    _write_jsonl(run_dir / "rejected-proposals.jsonl", list(state.rejected_proposals))

    manifest = json_safe(config.model_dump(mode="json"))
    manifest.update(
        {
            "run_id": run_id,
            "status": summary.status,
            "stop_reason": state.stop_reason,
            "summary": summary.model_dump(mode="json"),
        }
    )
    atomic_write_json(run_dir / "run.json", manifest)


def _write_jsonl(path: Path, rows: list[Any]) -> None:
    if path.exists():
        path.unlink()
    from harness.util import append_jsonl

    for row in rows:
        append_jsonl(path, row)


def json_safe(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: json_safe(v) for k, v in value.items()}
    if isinstance(value, list):
        return [json_safe(v) for v in value]
    return value


def execute_run(request: RunRequest) -> RunArtifacts:
    closers: list[Any] = []
    try:
        return _execute_run(request, closers)
    finally:
        # The long-term index holds an SQLite connection (and, in WAL mode, its -wal/-shm files);
        # closing it here is what lets a caller delete or move the workspace afterwards.
        for close in closers:
            try:
                close()
            except Exception:  # noqa: BLE001 - never mask the run's own outcome
                pass


def _execute_run(request: RunRequest, closers: list[Any]) -> RunArtifacts:
    root = Path(request.root)
    run_id = request.run_id or f"run-{utcnow().strftime('%Y%m%dT%H%M%S')}-{new_id('', 2)[1:]}"
    run_dir = Path(request.run_dir) if request.run_dir else request.resolved_runs_root() / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    snapshot_path = (
        Path(request.snapshot_path)
        if request.snapshot_path
        else Path(__file__).resolve().parents[3] / "tests" / "fixtures" / "vuln" / "snapshot_2026-09.json"
    )
    snapshot = VulnerabilitySnapshot.load(snapshot_path)

    memory = MemoryManager(root)
    # The manager's own index is the same database; sharing it keeps one connection per run.
    index = memory.index
    closers.append(memory.close)
    if request.public_key_path is None and not request.dev_embedded_key:
        raise ConfigError(
            "refusing to start a run without a --public-key trust anchor "
            "(pass --dev-embedded-key only for local development)"
        )

    resolver = ContextResolver(root=root, memory=memory, index=index)
    resolved: ResolvedContext = resolver.resolve(
        objective=request.objective,
        skill_name=request.skill,
        scope_path=Path(request.scope_path),
        public_key_path=request.public_key_path,
        run_id=run_id,
        dev_embedded_key=request.dev_embedded_key,
    )
    authority = _authority_for(request, resolved)
    if request.grant_aliases:
        wanted = set(request.grant_aliases)
        filtered = [g for g in resolved.grants.grants if g.alias in wanted]
        if not filtered:
            raise ConfigError(
                f"aliases {sorted(wanted)!r} are not in the scope; "
                f"authorised aliases: {resolved.aliases()}"
            )
        resolved.grants = GrantBook(filtered)
    elif request.target_alias:
        filtered = [g for g in resolved.grants.grants if g.alias == request.target_alias]
        if not filtered:
            raise ConfigError(
                f"alias {request.target_alias!r} is not in the scope; "
                f"authorised aliases: {resolved.aliases()}"
            )
        resolved.grants = GrantBook(filtered)
    _require_skill_inputs(resolved.skill, resolved.grants)
    # Compose the logical capability vocabulary onto the minted grants. The scope record speaks
    # about resources; skills speak about operations; this is the one place that says which
    # operation a resource kind can serve.
    resolved.grants = with_logical_capabilities(resolved.grants)

    # The run is authorised and past its precondition checks, so record that these entries were
    # surfaced into it. `last_used_at` is what a later curator prefers over entries that merely
    # exist, and nothing under `src/` wrote it before (R2-26). Retrieval does not order by it -
    # `LongTermIndex.search` orders by rank, then `created_at` - so this cannot change what a run
    # or a replay retrieves.
    if resolved.retrieved:
        index.mark_used([hit.entry.id for hit in resolved.retrieved], when=utcnow())

    budgets = _budgets_for(resolved.skill)
    model = build_client(
        backend=request.model_backend,
        model_id=request.model_id,
        endpoint=request.endpoint,
        allow_remote=request.allow_remote,
        script=Path(request.endpoint) if request.model_backend == "replay" and request.endpoint else None,
        api_key=request.api_key,
    )

    config = RunConfig(
        run_id=run_id,
        objective=request.objective,
        skill=resolved.skill.name,
        scope_id=resolved.scope.scope_id,
        scope_sha256=sha256_json(resolved.scope.model_dump(mode="json")),
        model=model.metadata,
        budgets=budgets,
        memory=resolved.memory,
        harness_version=__import__("harness").__version__,
        git_sha=_git_sha(root),
        # A scope signed for a rehearsal can never execute: `dry_run` is part of the signed payload,
        # and it was read by nothing, so a scope marked dry-run ran for real (R2-08). The request can
        # only ever add the restriction, never remove one the record carries.
        dry_run=bool(request.dry_run or resolved.scope.dry_run),
        created_at=utcnow(),
        enable_remote_egress=request.allow_remote,
        authority=authority[0],
        anchor_fingerprint=authority[1],
    )

    store = ArtifactStore(run_dir, run_id, max_bytes=budgets.max_artifact_bytes)
    events = EventLog(run_dir / "events.jsonl", run_id, listener=request.event_listener)
    provenance = ProvenanceLog(run_dir / "provenance.jsonl")
    ledger = TokenLedger(run_dir / "trace.jsonl", model.metadata)
    guard = BudgetGuard(budgets)
    replay = ReplayWriter(run_dir / "replay.json")
    taint = TaintTracker()

    parsers = ParserRegistry()
    _register_parsers(parsers)

    loop_state: dict[str, Any] = {}
    # MCP servers are started only now, after the scope has been verified and the context resolved:
    # a third-party process is not launched for a run that has no authority to exist.
    mcp_providers: list[Any] = []
    if request.mcp_config is not None:
        from harness.providers.mcp.config import load_mcp_providers

        mcp_providers = load_mcp_providers(
            Path(request.mcp_config),
            root=Path(request.root),
            allow_remote=request.allow_remote,
        )
    request = replace(request, extra_providers=tuple(request.extra_providers) + tuple(mcp_providers))
    registry = _build_registry(
        request, snapshot, observations=lambda: list(loop_state.get("observations", [])), run_id=run_id
    )
    try:

        # Provider-side egress, before the loop can use any of them (audit invariant 12). The gate's
        # objection was that ProviderSpec.requires_network_egress is declared by the provider and then
        # trusted, so a remote provider registering itself as local would be treated as a local
        # source. Assessment therefore keys off the transport the harness chose - a fact the harness
        # owns - and the declaration is only ever echoed for comparison. Fail closed: a provider that
        # is not permitted stops the run here rather than being quietly skipped, because a run that
        # silently lost a capability would report an incomplete investigation as a complete one.
        egress_assessments = [
            assess_provider_egress(
                spec.id,
                endpoint=spec.endpoint,
                declared_requires_egress=spec.requires_network_egress,
                egress_enabled=config.enable_remote_egress,
                local_subprocess=spec.transport == "local_subprocess",
            )
            for spec in registry.specs()
        ]
        for assessment in egress_assessments:
            events.append(
                "EGRESS_ASSESSED",
                {
                    "provider": assessment.provider,
                    "endpoint_class": assessment.endpoint_class,
                    "permitted": assessment.permitted,
                    "declared_by_provider": assessment.declared_by_provider,
                    "declaration_mismatch": assessment.declaration_mismatch,
                    "reasons": assessment.reasons,
                },
            )
            require_permitted(assessment)

        rules = RuleEngine()
        correlator = Correlator(run_id, aliases=dict(resolved.scope.aliases))
        policy = PolicyEngine(resolved.grants, dry_run=config.dry_run, strict=request.strict)
        gate = NecessityGate(registry, budgets, skill=resolved.skill, budgets_guard=guard)
        router = Router(registry)
        approvals = _approval_gate(request.approval_mode, request.approval_answers)

        loop = InvestigationLoop(
            config=config,
            context=resolved,
            model=model,
            registry=registry,
            gate=gate,
            policy=policy,
            approvals=approvals,
            store=store,
            events=events,
            provenance=provenance,
            ledger=ledger,
            budgets=guard,
            parsers=parsers,
            replay=replay,
            rules=rules,
            snapshot=snapshot,
            correlator=correlator,
            builder=ContextBuilder(),
            taint=taint,
            router=router,
            alert_context=request.alert_context,
            log_files=request.log_files,
            log_root=Path(request.log_root) if request.log_root else None,
        )
        # The matcher reads the loop's live observation set, which is why this indirection exists:
        # the provider must never be handed model-supplied data about which evidence to read.
        registry.get("native:cve_matcher").observations = lambda: list(
            loop.state.observations.values()
        )  # type: ignore[attr-defined]

        state = loop.run()
        loop_state["observations"] = list(state.observations.values())
        summary = loop.summary

        if request.enable_memory_curation:
            _curate_memory(memory, index, state, events, run_id)

        _persist(run_dir, run_id, config, summary, state, policy)
        # The run directory carries its own authorisation record. A run whose scope record only existed
        # on the machine that started it could not be audited later, and the scope is the artifact that
        # answers "under whose authority did this happen?".
        from harness.util import atomic_write_json as _write_json

        _write_json(run_dir / "scope.json", resolved.scope.model_dump(mode="json"))
        # The minted grants, recorded so an execution's `grant` field is resolvable from the run
        # directory alone. Minting is not re-derivable: grant ids come from `new_id`, so re-minting
        # from scope.json produces different ids and every reference would look unknown. Recording
        # them closes the same class of gap as policy-decisions.jsonl - a required field that nothing
        # could check.
        _write_json(
            run_dir / "grants.json",
            [grant.model_dump(mode="json") for grant in resolved.grants.grants],
        )
        # The egress assessment is part of the run's authority record: it is the evidence that each
        # provider was judged on how the harness reached it rather than on what it claimed.
        _write_json(
            run_dir / "egress.json",
            [
                {
                    **assessment.model_dump(mode="json"),
                    # A derived property, so model_dump does not carry it. It is the single most
                    # useful field for an auditor: it says a provider's claim about itself disagreed
                    # with how the harness actually reached it.
                    "declaration_mismatch": assessment.declaration_mismatch,
                }
                for assessment in egress_assessments
            ],
        )

        from harness.report.build import write_report

        report_md, report_json = write_report(run_dir=run_dir)
        return RunArtifacts(
            run_id=run_id,
            run_dir=run_dir,
            report_markdown=report_md,
            report_json=report_json,
            summary=summary,
            stop_reason=state.stop_reason,
        )
    finally:
        if mcp_providers:
            from harness.providers.mcp.config import close_all

            close_all(mcp_providers)


def _curate_memory(memory: MemoryManager, index: LongTermIndex, state: Any, events: EventLog, run_id: str) -> None:
    """Post-run memory curation (design 01, step 15).

    Memory writes happen after the investigation is over, which is what keeps the run's evidence
    graph independent of anything the harness learned while producing it.
    """
    from harness.memory.curator import MemoryCurator

    try:
        curator = MemoryCurator(memory, index)
        proposal = curator.propose(
            run_id=run_id,
            findings=list(state.findings),
            gaps=list(state.gaps),
            # The loop records per-call telemetry; passing `[]` here made the curator's call-order
            # lesson unreachable (R2-26). The telemetry is metadata about calls the run already
            # made, so it cannot become evidence - it only decides what the curator may derive.
            provider_calls=list(state.telemetry),
            events=events.records(),
        )
    except Exception as exc:  # noqa: BLE001 - a curation failure must not invalidate a good run
        events.append("MEMORY_UPDATE_FAILED", {"reason": str(exc)})
        return
    events.append(
        "MEMORY_UPDATE_PROPOSED",
        {
            "active_sections": {k: v for k, v in proposal.active_sections.items()},
            "long_term_entries": [e.id for e in proposal.long_term_entries],
            "rationale": proposal.rationale,
        },
    )
    commit = curator.commit(proposal, run_id=run_id)
    for entry_id in commit.promoted:
        events.append("LONG_TERM_MEMORY_WRITTEN", {"entry": entry_id, "run": run_id})
    if commit.compaction is not None:
        events.append(
            "MEMORY_COMPACTED",
            {
                "before": commit.compaction.before_digest,
                "after": commit.compaction.after_digest,
                "archived": commit.compaction.archived_snapshot,
                "removed_duplicates": commit.compaction.removed_duplicates,
            },
        )


def _git_sha(root: Path) -> str | None:
    import subprocess

    try:
        out = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    sha = out.stdout.strip()
    return sha or None
