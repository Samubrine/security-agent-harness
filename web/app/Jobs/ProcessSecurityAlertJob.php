<?php

namespace App\Jobs;

use App\Agent\Harness\RunOwnership;
use App\Contracts\InvestigationResultV1;
use App\Models\AuditLog;
use App\Models\SecurityAlert;
use App\Security\ActionApprovalService;
use App\Security\ScopeMinter;
use App\Support\LlmProfiles;
use Illuminate\Contracts\Queue\ShouldBeUnique;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Illuminate\Support\Facades\Process;
use Illuminate\Support\Str;
use Throwable;

/**
 * Asynchronous Layer 2 bridge: runs `python -m harness.cli investigate-alert --json`
 * for an ingested SIEM alert and persists the validated `investigation_result_v1` payload.
 */
class ProcessSecurityAlertJob implements ShouldBeUnique, ShouldQueue
{
    use Queueable;

    public int $tries = 1;

    public int $timeout = 240;

    public function __construct(public readonly int $securityAlertId) {}

    public function uniqueId(): string
    {
        return 'security-alert-'.$this->securityAlertId;
    }

    public function handle(): void
    {
        $alert = SecurityAlert::find($this->securityAlertId);
        if ($alert === null) {
            return;
        }

        $alert->update(['pipeline_status' => 'investigating', 'error_message' => null]);

        $harness = config('agent.harness');
        // The alert owner's model (Pengaturan, Model AI); a queued job has no signed-in user.
        $llm = LlmProfiles::configFor($alert->user);

        $alertsDir = storage_path('app/harness-alerts');
        if (! is_dir($alertsDir)) {
            mkdir($alertsDir, 0775, true);
        }

        $safeName = preg_replace('/[^A-Za-z0-9._-]/', '_', $alert->alert_id) ?: ('alert-'.$alert->id);
        $alertFile = $alertsDir.DIRECTORY_SEPARATOR.$safeName.'-'.Str::lower(Str::random(6)).'.json';
        $runId = 'run-'.now()->utc()->format('Ymd\THis').'-'.Str::lower(Str::random(4));
        $runsRoot = $harness['runs_dir'] ?? storage_path('app/harness-runs');
        if (! is_dir($runsRoot)) {
            mkdir($runsRoot, 0775, true);
        }
        $runDir = $runsRoot.DIRECTORY_SEPARATOR.$runId;
        if ($alert->user_id !== null) {
            // The run belongs to the alert's owner, and only they can open it (AUTHZ-01, D33).
            app(RunOwnership::class)->record($runId, 'alert_pipeline', (int) $alert->user_id);
        }

        file_put_contents(
            $alertFile,
            json_encode($alert->inbound_payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT),
        );

        try {
            $alert->loadMissing('server');
            $usingUserScope = false;
            $scopePath = (string) ($harness['scope'] ?? '');
            if ($alert->user_id !== null) {
                $userScopesDir = (string) ($harness['user_scopes_dir'] ?? storage_path('app/harness-scopes'));
                $candidateScope = rtrim($userScopesDir, DIRECTORY_SEPARATOR).DIRECTORY_SEPARATOR."user-{$alert->user_id}.signed.json";
                if (is_file($candidateScope)) {
                    $scopePath = $candidateScope;
                    $usingUserScope = true;
                } elseif (! (bool) ($harness['allow_shared_lab_scope_fallback'] ?? false)) {
                    $alert->update([
                        'pipeline_status' => 'failed',
                        'processed_at' => now()->utc(),
                        'error_message' => 'No minted per-user signed scope exists for this alert owner (OWN-03/OWN-04).',
                    ]);

                    return;
                }
            }

            // OWN-04 / Issue #47: unverified servers MUST NEVER run active live probes against a
            // shared lab scope or borrow another server's passive log root.
            if ($alert->server !== null && ! $alert->server->isCurrentlyVerified()) {
                $serverMeta = is_array($alert->server->metadata) ? $alert->server->metadata : [];
                $rawLogPath = is_string($serverMeta['log_path'] ?? null) ? trim($serverMeta['log_path']) : '';
                $serverHasOwnPassiveLog = $rawLogPath !== ''
                    && ScopeMinter::resolveAllowedLogPath($rawLogPath, $alert->user_id) !== null;
                $scopeData = is_file($scopePath) ? json_decode((string) file_get_contents($scopePath), true) : null;
                $aliasTarget = is_array($scopeData['aliases'] ?? null) ? ($scopeData['aliases'][$alert->host_alias] ?? null) : null;
                $hasNetAlias = is_string($aliasTarget) && str_starts_with($aliasTarget, 'net:');

                if (! $usingUserScope || ! $serverHasOwnPassiveLog || $hasNetAlias) {
                    $alert->update([
                        'pipeline_status' => 'awaiting_review',
                        'processed_at' => now()->utc(),
                        'error_message' => 'Server is unverified (OWN-04): active live probes refused; verify ownership or configure a passive log source.',
                    ]);
                    AuditLog::create([
                        'user_id' => $alert->user_id,
                        'event_type' => 'alert.unverified_server_held',
                        'actor_type' => 'system',
                        'subject_type' => SecurityAlert::class,
                        'subject_id' => $alert->alert_id,
                        'context' => [
                            'server_id' => $alert->server_id,
                            'verification_status' => $alert->server->verification_status,
                        ],
                    ]);

                    return;
                }
            }

            $providerMode = (string) ($harness['provider_mode'] ?? 'live');
            $command = [
                (string) ($harness['python'] ?? 'python'),
                '-m', 'harness.cli', 'investigate-alert',
                '--alert-file', $alertFile,
                '--scope', $scopePath,
                '--public-key', (string) ($harness['public_key'] ?? ''),
                '--provider-mode', $providerMode,
                '--run-id', $runId,
                '--out', $runDir,
                '--json',
            ];

            if (! empty($harness['strict'])) {
                $command[] = '--strict';
            }

            $mcp = (string) ($harness['mcp_config'] ?? '');
            if ($mcp !== '' && is_file($mcp)) {
                array_push($command, '--mcp-config', $mcp);
            }

            $eventsDb = (string) ($harness['events_db'] ?? '');
            if ($eventsDb !== '' && is_file($eventsDb)) {
                array_push($command, '--events-db', $eventsDb);
            }

            $queueDb = (string) ($harness['triage_queue_db'] ?? '');
            if ($queueDb !== '') {
                array_push($command, '--triage-queue-db', $queueDb);
            }

            $harnessRoot = (string) ($harness['root'] ?? base_path('../harness'));
            $env = [
                'PYTHONPATH' => $harnessRoot.DIRECTORY_SEPARATOR.'src',
                'PYTHONIOENCODING' => 'utf-8',
                'COLUMNS' => '400',
            ];

            $planner = (string) ($harness['planner'] ?? 'scripted');
            $baseUrl = (string) ($llm['base_url'] ?? '');
            $apiKey = (string) ($llm['api_key'] ?? '');
            if ($planner === 'llm') {
                if (($llm['available'] ?? true) === false || trim($baseUrl) === '' || trim((string) ($llm['model'] ?? '')) === '') {
                    $alert->update([
                        'pipeline_status' => 'failed',
                        'processed_at' => now()->utc(),
                        'error_message' => 'No usable LLM profile is configured for this alert owner (GOV-09). Select an available model in Pengaturan.',
                    ]);

                    return;
                }
                $parsedPort = parse_url($baseUrl, PHP_URL_PORT);
                $backend = $parsedPort === 11434 && ! str_ends_with($baseUrl, '/v1') ? 'ollama' : 'openai';
                array_push(
                    $command,
                    '--model-backend', $backend,
                    '--model', (string) ($llm['model'] ?? 'qwen3:14b'),
                    '--endpoint', $baseUrl,
                );
                if (LlmProfiles::isRemoteUrl($baseUrl)) {
                    $command[] = '--allow-remote-egress';
                }
                if ($apiKey !== '') {
                    // SVC-01: credentials passed strictly via environment variable, never CLI args.
                    $env['HARNESS_MODEL_API_KEY'] = $apiKey;
                }
            }

            $result = Process::path($harnessRoot)
                ->env($env)
                ->timeout((int) ($harness['timeout'] ?? 180))
                ->run($command);

            $payload = $this->parseJsonPayload($result->output());
            if (! $result->successful() || $payload === null) {
                $why = trim($result->errorOutput()) ?: trim($result->output());
                $alert->update([
                    'pipeline_status' => 'failed',
                    'processed_at' => now()->utc(),
                    'error_message' => Str::limit(preg_replace('/\s+/', ' ', $why) ?: 'Harness exited '.$result->exitCode(), 500),
                ]);

                return;
            }

            // D31 / §8 defense-in-depth ceiling: high/critical alerts MUST NEVER auto-close as filtered_noise.
            $pipelineStatus = (string) ($payload['pipeline_status'] ?? 'failed');
            if ($pipelineStatus === 'filtered_noise' && in_array($alert->siem_severity, ['high', 'critical'], true)) {
                $pipelineStatus = 'awaiting_review';
                $payload['pipeline_status'] = 'awaiting_review';
            }

            // Validate against shared M0 InvestigationResultV1 DTO when full alert_summary is present.
            if (isset($payload['alert_summary']) && is_array($payload['alert_summary'])) {
                $dto = InvestigationResultV1::fromArray($payload);
                $payload = $dto->toArray();
            }

            $alert->update([
                'pipeline_status' => $pipelineStatus,
                'disposition' => $payload['investigation']['disposition'] ?? null,
                'run_id' => $payload['investigation']['run_id'] ?? null,
                'processed_at' => now()->utc(),
                'result_payload' => $payload,
                'error_message' => $payload['error'] ?? null,
            ]);

            if ($pipelineStatus === 'awaiting_approval') {
                app(ActionApprovalService::class)->syncPendingForAlert($alert->fresh());
            }

            // AUD-01 / AUD-03: record immutable alert processing decision without secrets.
            AuditLog::create([
                'user_id' => $alert->user_id,
                'event_type' => $pipelineStatus === 'filtered_noise' ? 'alert.filtered' : 'alert.processed',
                'actor_type' => 'system',
                'subject_type' => SecurityAlert::class,
                'subject_id' => $alert->alert_id,
                'context' => [
                    'pipeline_status' => $pipelineStatus,
                    'disposition' => $payload['investigation']['disposition'] ?? null,
                    'governance_mode' => $payload['escalation']['governance_mode'] ?? null,
                    'run_id' => $payload['investigation']['run_id'] ?? null,
                ],
            ]);
        } catch (Throwable $e) {
            report($e);
            $alert->update([
                'pipeline_status' => 'failed',
                'processed_at' => now()->utc(),
                'error_message' => Str::limit($e->getMessage(), 500),
            ]);
        } finally {
            if (is_file($alertFile)) {
                @unlink($alertFile);
            }
        }
    }

    /**
     * @return array<string, mixed>|null
     */
    private function parseJsonPayload(string $output): ?array
    {
        $start = strpos($output, '{');
        $end = strrpos($output, '}');
        if ($start === false || $end === false) {
            return null;
        }
        $decoded = json_decode(substr($output, $start, $end - $start + 1), true);

        return is_array($decoded) && isset($decoded['schema_version'], $decoded['pipeline_status'])
            ? $decoded
            : null;
    }
}
