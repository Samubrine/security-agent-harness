<?php

namespace Tests\Feature;

use App\Agent\LlmClient;
use App\Agent\LlmException;
use App\Jobs\ProcessSecurityAlertJob;
use App\Models\IngestToken;
use App\Models\SecurityAlert;
use App\Models\Server;
use App\Models\User;
use App\Security\IngestRequestVerifier;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Process;
use Illuminate\Support\Facades\Queue;
use Tests\TestCase;

class AlertPipelineTest extends TestCase
{
    use RefreshDatabase;

    /** @return array<string, mixed> */
    private function sampleAlert(array $overrides = []): array
    {
        return array_replace_recursive([
            'schema_version' => '1.0',
            'alert_id' => 'siem-20261213-0042',
            'detected_at' => '2026-12-13T08:15:22Z',
            'siem_source' => 'aegis-siem',
            'rule' => [
                'id' => 'SIEM-SSH-001',
                'name' => 'Repeated SSH authentication failures',
                'category' => 'authentication',
                'severity' => 'high',
            ],
            'target' => [
                'host_alias' => 'lab-web-01',
                'ip' => '10.77.0.11',
                'service_hint' => 'ssh',
                'port_hint' => 22,
            ],
            'actor' => [
                'src_ip' => '198.51.100.44',
                'user' => 'admin',
            ],
            'evidence_context' => [
                'log_alias' => 'lab-logs',
                'log_file' => 'auth.log',
                'event_count' => 18,
                'window_seconds' => 60,
                'raw_excerpt' => [
                    'Dec 13 08:14:25 lab-web-01 sshd[412]: Failed password for invalid user admin from 198.51.100.44 port 54321 ssh2',
                ],
            ],
        ], $overrides);
    }

    public function test_ingest_dispatches_job_asynchronously_and_is_idempotent(): void
    {
        Queue::fake();
        $server = Server::create([
            'user_id' => User::factory()->create()->id,
            'name' => 'lab-web-01',
            'alias' => 'lab-web-01',
            'address' => '10.77.0.11',
        ]);
        [, $token, $secret] = IngestToken::issue($server);

        $rawBody = json_encode($this->sampleAlert(), JSON_UNESCAPED_SLASHES);
        $ts = time();
        $headers = [
            'HTTP_AUTHORIZATION' => 'Bearer '.$token,
            'HTTP_X_AEGIS_TIMESTAMP' => (string) $ts,
            'HTTP_X_AEGIS_SIGNATURE' => IngestRequestVerifier::sign($rawBody, $secret, $ts),
            'CONTENT_TYPE' => 'application/json',
            'HTTP_ACCEPT' => 'application/json',
        ];

        // Missing auth -> 401
        $this->call('POST', '/api/v1/alerts/ingest', [], [], [], ['CONTENT_TYPE' => 'application/json', 'HTTP_ACCEPT' => 'application/json'], $rawBody)
            ->assertStatus(401);

        // Valid per-server Bearer + HMAC -> 202 Accepted + queued job
        $this->call('POST', '/api/v1/alerts/ingest', [], [], [], $headers, $rawBody)
            ->assertStatus(202)
            ->assertJsonPath('alert_id', 'siem-20261213-0042')
            ->assertJsonPath('pipeline_status', 'queued');

        Queue::assertPushed(ProcessSecurityAlertJob::class, 1);

        // Duplicate alert_id -> 200 OK without dispatching a second job (ING-05)
        $this->call('POST', '/api/v1/alerts/ingest', [], [], [], $headers, $rawBody)
            ->assertStatus(200)
            ->assertJsonPath('duplicate', true);

        Queue::assertPushed(ProcessSecurityAlertJob::class, 1);
    }

    public function test_process_security_alert_job_runs_investigate_alert_and_persists_result(): void
    {
        $user = User::factory()->create();
        $alert = SecurityAlert::create([
            'user_id' => $user->id,
            'alert_id' => 'siem-20261213-0099',
            'siem_source' => 'aegis-siem',
            'rule_id' => 'SIEM-SSH-001',
            'rule_name' => 'Repeated SSH authentication failures',
            'siem_severity' => 'high',
            'host_alias' => 'lab-web-01',
            'src_ip' => '198.51.100.44',
            'log_file' => 'auth.log',
            'pipeline_status' => 'queued',
            'detected_at' => '2026-12-13T08:15:22Z',
            'inbound_payload' => $this->sampleAlert(['alert_id' => 'siem-20261213-0099']),
        ]);

        config([
            'agent.harness.planner' => 'llm',
            'agent.harness.provider_mode' => 'live',
            'agent.llm.base_url' => 'https://senopati.its.ac.id/llm-gateway/v1',
            'agent.llm.api_key' => 'secret-gateway-key',
            'agent.llm.model' => 'qwen3:14b',
        ]);

        $fakeOutput = json_encode([
            'schema_version' => '1.0',
            'alert_id' => 'siem-20261213-0099',
            'detected_at' => '2026-12-13T08:15:22Z',
            'processed_at' => '2026-12-13T08:15:48Z',
            'pipeline_status' => 'awaiting_approval',
            'alert_summary' => [
                'siem_source' => 'aegis-siem',
                'rule_id' => 'SIEM-SSH-001',
                'rule_name' => 'Repeated SSH authentication failures',
                'siem_severity' => 'high',
                'host_alias' => 'lab-web-01',
                'src_ip' => '198.51.100.44',
                'log_file' => 'auth.log',
            ],
            'investigation' => [
                'run_id' => 'run-20261213T081524-7a9c',
                'skill' => 'entry_point',
                'target_alias' => 'lab-web-01',
                'objective' => 'Investigate SIEM-SSH-001 on lab-web-01.',
                'provider_mode' => 'live',
                'planner' => 'llm',
                'status' => 'completed',
                'disposition' => 'confirmed_threat',
                'overall_severity' => 'high',
                'executive_summary' => 'Confirmed brute force.',
                'findings' => [],
                'cross_checks' => [],
                'evidence_gaps' => [],
                'stats' => ['steps' => 2, 'provider_calls' => 2, 'observations' => 5, 'findings' => 1, 'gaps' => 0],
                'integrity' => [
                    'chain_verified' => true,
                    'all_findings_evidenced' => true,
                    'hallucination_checks_passed' => true,
                    'rejected_findings_count' => 0,
                ],
            ],
            'escalation' => [
                'triggered' => true,
                'governance_mode' => 'awaiting_user_approval',
                'priority' => 'high',
                'summary' => 'Paused Tier 2 block_source_ip for Owner approval.',
                'proposed_actions' => [[
                    'action_id' => 'act-block0001',
                    'action_type' => 'block_source_ip',
                    'risk_level' => 'MEDIUM',
                    'policy_verdict' => 'ask',
                    'approval_status' => 'pending',
                    'execution_result' => ['status' => 'not_executed'],
                ]],
            ],
            'error' => null,
        ]);

        Process::fake([
            '*' => Process::result(output: $fakeOutput, exitCode: 0),
        ]);

        (new ProcessSecurityAlertJob($alert->id))->handle();

        // SVC-01: API key passed strictly via env, never in CLI arguments
        Process::assertRan(function ($process) {
            $cmd = is_array($process->command) ? implode(' ', $process->command) : (string) $process->command;

            return str_contains($cmd, 'investigate-alert')
                && str_contains($cmd, '--provider-mode live')
                && str_contains($cmd, '--allow-remote-egress')
                && ! str_contains($cmd, 'secret-gateway-key')
                && ($process->environment['HARNESS_MODEL_API_KEY'] ?? null) === 'secret-gateway-key';
        });

        $alert->refresh();
        $this->assertSame('awaiting_approval', $alert->pipeline_status);
        $this->assertSame('confirmed_threat', $alert->disposition);
        $this->assertSame('run-20261213T081524-7a9c', $alert->run_id);
        $this->assertIsArray($alert->result_payload);
    }

    public function test_job_enforces_d31_high_severity_non_auto_close_ceiling(): void
    {
        $alert = SecurityAlert::create([
            'alert_id' => 'siem-20261213-d31',
            'siem_source' => 'aegis-siem',
            'rule_id' => 'SIEM-HIGH-01',
            'rule_name' => 'Critical uncorroborated alert',
            'siem_severity' => 'critical',
            'host_alias' => 'lab-web-01',
            'pipeline_status' => 'queued',
            'detected_at' => '2026-12-13T08:15:22Z',
            'inbound_payload' => $this->sampleAlert(['alert_id' => 'siem-20261213-d31', 'rule' => ['severity' => 'critical']]),
        ]);

        $fakeOutput = json_encode([
            'schema_version' => '1.0',
            'alert_id' => 'siem-20261213-d31',
            'pipeline_status' => 'filtered_noise',
            'investigation' => ['disposition' => 'false_positive', 'run_id' => 'run-20261213T081524-0001'],
            'escalation' => ['triggered' => false, 'governance_mode' => 'not_triggered', 'proposed_actions' => []],
        ]);

        Process::fake(['*' => Process::result(output: $fakeOutput, exitCode: 0)]);

        (new ProcessSecurityAlertJob($alert->id))->handle();

        $alert->refresh();
        $this->assertSame('awaiting_review', $alert->pipeline_status);
    }

    public function test_alerts_api_enforces_per_user_isolation(): void
    {
        $owner = User::factory()->create();
        $other = User::factory()->create();

        SecurityAlert::create([
            'user_id' => $owner->id,
            'alert_id' => 'siem-owner-only-1',
            'siem_source' => 'aegis-siem',
            'rule_id' => 'SIEM-1',
            'rule_name' => 'Owner alert',
            'siem_severity' => 'medium',
            'host_alias' => 'lab-web-01',
            'pipeline_status' => 'queued',
            'detected_at' => '2026-12-13T08:15:22Z',
            'inbound_payload' => $this->sampleAlert(['alert_id' => 'siem-owner-only-1']),
        ]);

        $this->actingAs($owner)
            ->getJson('/api/v1/alerts/siem-owner-only-1')
            ->assertOk()
            ->assertJsonPath('alert_id', 'siem-owner-only-1');

        // AUTHZ-04: Cross-account access returns 404
        $this->actingAs($other)
            ->getJson('/api/v1/alerts/siem-owner-only-1')
            ->assertNotFound();
    }

    public function test_llm_client_never_disables_tls_verification_on_cert_error(): void
    {
        Http::fake(function () {
            throw new ConnectionException('cURL error 60: SSL certificate problem: unable to get local issuer certificate');
        });

        $client = new LlmClient('https://senopati.its.ac.id/llm-gateway/v1', 'key', 'qwen3:14b');

        $this->expectException(LlmException::class);
        $this->expectExceptionMessage('TLS certificate verification failed');
        $client->chat([['role' => 'user', 'content' => 'hello']]);
    }
}
