<?php

/*
|--------------------------------------------------------------------------
| Agentic chat configuration
|--------------------------------------------------------------------------
|
| The chat agent is an LLM in a loop with tools. The LLM decides which tool to call; Laravel
| executes the call, records it as a ToolExecutionLog, and feeds the result back until the
| model has enough to answer. Everything here can be overridden from .env.
|
*/

// Same location harness/scripts/gen_scope_keypair.py uses: $XDG_CONFIG_HOME or ~/.config.
$home = getenv('USERPROFILE') ?: (getenv('HOME') ?: '');
$configHome = getenv('XDG_CONFIG_HOME') ?: $home.DIRECTORY_SEPARATOR.'.config';
$scopeDir = $configHome.DIRECTORY_SEPARATOR.'security-agent-harness';

// The Python harness is the sibling `harness/` directory of this Laravel app (`web/`).
$harnessRoot = env('HARNESS_ROOT') ?: (realpath(base_path('../harness')) ?: base_path('../harness'));

$defaultPython = 'python';
foreach (['.venv/Scripts/python.exe', '.venv/bin/python'] as $candidate) {
    $path = $harnessRoot.DIRECTORY_SEPARATOR.$candidate;
    if (is_file($path)) {
        $defaultPython = $path;
        break;
    }
}

return [

    // Any OpenAI-compatible /chat/completions endpoint. Defaults to the ITS LLM gateway.
    'llm' => [
        'base_url' => rtrim(env('LLM_BASE_URL', 'https://senopati.its.ac.id/llm-gateway/v1'), '/'),
        'api_key' => env('LLM_API_KEY'),
        'model' => env('LLM_MODEL', 'qwen3:14b'),
        'temperature' => (float) env('LLM_TEMPERATURE', 0.2),
        'timeout' => (int) env('LLM_TIMEOUT', 120),
        // native: send OpenAI `tools` and read `tool_calls`.
        // json:   describe the tools in the prompt and parse <tool_call>{...}</tool_call> from text.
        // auto:   native first; fall back to json if the gateway rejects `tools`.
        'tool_mode' => env('LLM_TOOL_MODE', 'auto'),
    ],

    // Models the owner can pick in Pengaturan, Model AI (#46). Endpoints and keys stay here; a user
    // stores only the profile name. A profile without its own base_url, api_key or model takes it
    // from the 'llm' block above, so an install that sets only LLM_* behaves as before. A remote profile is offered once its API key is set.
    'llm_default_profile' => env('LLM_PROFILE', 'byok'),
    'llm_profiles' => [
        'ollama' => [
            'label' => 'Lokal (Ollama)',
            'base_url' => env('LLM_OLLAMA_BASE_URL', 'http://127.0.0.1:11434/v1'),
            // Ollama ignores the key; a placeholder lets the harness plan with it.
            'api_key' => env('LLM_OLLAMA_API_KEY', 'ollama'),
            'model' => env('LLM_OLLAMA_MODEL', 'qwen3:8b'),
        ],
        'senopati' => [
            'label' => 'Senopati (ITS)',
            'base_url' => env('LLM_SENOPATI_BASE_URL', 'https://senopati.its.ac.id/llm-gateway/v1'),
            'api_key' => env('LLM_SENOPATI_API_KEY'),
            'model' => env('LLM_SENOPATI_MODEL', 'qwen3:14b'),
        ],
        // No endpoint of its own: BYOK is the 'llm' block above (LLM_BASE_URL, LLM_API_KEY, LLM_MODEL).
        'byok' => [
            'label' => env('LLM_LABEL', 'BYOK (OpenAI-compatible)'),
        ],
    ],

    // Optional CA bundle (PEM) for outgoing HTTPS. Set by the root scripts/setup.py when PHP has none.
    // Automatically falls back to storage/app/cacert.pem without requiring modifications to .env.
    'ca_bundle' => env('AGENT_CA_BUNDLE') ?: (file_exists(storage_path('app/cacert.pem')) ? storage_path('app/cacert.pem') : null),

    // Hard stop for the agent loop: at most this many LLM turns per user message.
    'max_steps' => (int) env('AGENT_MAX_STEPS', 6),

    // How many earlier chat messages are replayed to the model as conversation history.
    'history_messages' => (int) env('AGENT_HISTORY_MESSAGES', 12),

    // The Python investigation harness that lives in this same repository (../harness).
    'harness' => [
        'python' => env('HARNESS_PYTHON', $defaultPython),
        'root' => $harnessRoot,
        'scope' => env('HARNESS_SCOPE', $scopeDir.DIRECTORY_SEPARATOR.'lab_scope.signed.json'),
        'public_key' => env('HARNESS_PUBLIC_KEY', $scopeDir.DIRECTORY_SEPARATOR.'scope_ed25519_public.pem'),
        // Private signing key MUST live in a dedicated directory outside public/, harness/, and log roots (OWN-03).
        'private_key' => env('HARNESS_PRIVATE_KEY', storage_path('app/private/scope-authority/scope_ed25519_private.pem')),
        'user_scopes_dir' => env('HARNESS_USER_SCOPES_DIR', storage_path('app/harness-scopes')),
        // Fail closed when a signed-in user has no minted user scope (OWN-04). Only enable in local lab demos/tests.
        'allow_shared_lab_scope_fallback' => (bool) env('HARNESS_ALLOW_SHARED_LAB_SCOPE_FALLBACK', false),
        'runs_dir' => env('HARNESS_RUNS_DIR', storage_path('app/harness-runs')),
        'timeout' => (int) env('HARNESS_TIMEOUT', 180),
        // scripted: the harness's deterministic planner (fast, always works offline).
        // llm:      the harness plans with the same LLM as the chat, and falls back to the
        //           scripted planner if the model cannot produce a valid plan.
        'planner' => env('HARNESS_PLANNER', 'llm'),
        // Ask the operator before MEDIUM-risk harness calls as well as HIGH-risk ones. The shipped
        // MCP server (asset inventory) is MEDIUM, so with this on it never runs without an OK.
        'strict' => (bool) env('HARNESS_STRICT', true),
        // MCP servers the harness starts and registers as providers (see harness/mcp_servers/).
        'mcp_config' => env('HARNESS_MCP_CONFIG', $harnessRoot.DIRECTORY_SEPARATOR.'config'.DIRECTORY_SEPARATOR.'mcp_servers.json'),
        'skills_dir' => env('HARNESS_SKILLS_DIR', $harnessRoot.DIRECTORY_SEPARATOR.'src'.DIRECTORY_SEPARATOR.'harness'.DIRECTORY_SEPARATOR.'skills'),
        // live (default for SIEM alerts) | fixture | auto
        'provider_mode' => env('HARNESS_PROVIDER_MODE', 'live'),
        // Optional Layer 1 SQLite events database for `log.query`
        'events_db' => env('HARNESS_EVENTS_DB'),
        // SQLite DB used for serial deduplicated alert triage queueing
        'triage_queue_db' => env('HARNESS_TRIAGE_QUEUE_DB', storage_path('app/harness-triage-queue.sqlite')),
        // Dedicated HMAC-SHA256 secret for signing ApprovalRecord payloads passed to `harness execute-action` (#49 H-01).
        // Must NOT reuse APP_KEY; required for non-dry-run Tier 2 execution.
        'approval_hmac_secret' => env('HARNESS_APPROVAL_HMAC_SECRET'),
        'actions_state_dir' => env('HARNESS_ACTIONS_STATE_DIR', storage_path('app/harness-actions-state')),
    ],

    // Layer 1 SIEM ingest (ING-01..07). Credentials are per server: `php artisan aegis:ingest-token`
    // issues a Bearer token and its HMAC signing secret. There is no shared/global token.
    'ingest' => [
        'skew_seconds' => (int) env('AEGIS_INGEST_SKEW_SECONDS', 300),
        'max_body_bytes' => (int) env('AEGIS_INGEST_MAX_BODY_BYTES', 1_048_576),
        'per_token_per_minute' => (int) env('AEGIS_INGEST_PER_TOKEN_PER_MINUTE', 60),
        'per_ip_per_minute' => (int) env('AEGIS_INGEST_PER_IP_PER_MINUTE', 120),
    ],

    // Server ownership verification & auto Ed25519 scope minting (OWN-01..06, D32).
    'ownership' => [
        'token_ttl_hours' => (int) env('AEGIS_VERIFY_TOKEN_TTL_HOURS', 24),
        'reverify_days' => (int) env('AEGIS_VERIFY_REVERIFY_DAYS', 30),
        'reverify_grace_failures' => (int) env('AEGIS_VERIFY_REVERIFY_GRACE_FAILURES', 3),
        'http_timeout' => (int) env('AEGIS_VERIFY_HTTP_TIMEOUT', 10),
        // MUST be set to false in production deployments; only enabled for local lab/Docker demos.
        'allow_local_docker' => (bool) env('AEGIS_ALLOW_LOCAL_DOCKER_VERIFY', true),
        // Only log paths whose realpath sits inside these app-owned directories may be minted into `fs:` scopes.
        'allowed_log_roots' => array_values(array_filter(array_map(
            'trim',
            explode(',', (string) env('AEGIS_ALLOWED_LOG_ROOTS', storage_path('app/server-logs'))),
        ))),
    ],

    // Layer 3 Tier 2 escalation execution controls (D30, GOV-01..06).
    'escalation' => [
        'dry_run' => (bool) env('AEGIS_ESCALATION_DRY_RUN', true),
    ],

    // Public vulnerability information: NIST National Vulnerability Database, CVE API 2.0.
    'nvd' => [
        'base_url' => env('NVD_BASE_URL', 'https://services.nvd.nist.gov/rest/json/cves/2.0'),
        'api_key' => env('NVD_API_KEY'),
        'timeout' => (int) env('NVD_TIMEOUT', 20),
    ],

];
