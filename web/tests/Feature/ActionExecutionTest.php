<?php

namespace Tests\Feature;

use App\Jobs\ExecuteApprovedActionJob;
use App\Models\ActionApproval;
use App\Models\SecurityAlert;
use App\Models\Server;
use App\Models\User;
use App\Security\ActionApprovalService;
use App\Services\ActionExecutionService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Process;
use RuntimeException;
use Tests\TestCase;

class ActionExecutionTest extends TestCase
{
    use RefreshDatabase;

    private function createAlertWithTier2AndTier3Actions(): SecurityAlert
    {
        $user = User::factory()->create();
        $expiresAt = now()->utc()->addMinutes(15)->toIso8601String();
        $argsHash = 'sha256:'.str_repeat('a', 64);

        return SecurityAlert::create([
            'user_id' => $user->id,
            'alert_id' => 'siem-20261213-l3-01',
            'siem_source' => 'aegis-siem',
            'rule_id' => 'SIEM-SSH-001',
            'rule_name' => 'Repeated SSH authentication failures',
            'siem_severity' => 'high',
            'host_alias' => 'lab-web-01',
            'src_ip' => '198.51.100.44',
            'log_file' => 'auth.log',
            'pipeline_status' => 'awaiting_approval',
            'disposition' => 'confirmed_threat',
            'run_id' => 'run-20261213T081524-7a9c',
            'detected_at' => '2026-12-13T08:15:22Z',
            'processed_at' => '2026-12-13T08:15:48Z',
            'inbound_payload' => ['schema_version' => '1.0', 'alert_id' => 'siem-20261213-l3-01'],
            'result_payload' => [
                'schema_version' => '1.0',
                'alert_id' => 'siem-20261213-l3-01',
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
                    'disposition' => 'confirmed_threat',
                ],
                'escalation' => [
                    'triggered' => true,
                    'governance_mode' => 'awaiting_user_approval',
                    'priority' => 'high',
                    'summary' => 'Tier 2 action pending Owner approval.',
                    'proposed_actions' => [
                        [
                            'action_id' => 'act-blk-0001',
                            'action_type' => 'block_source_ip',
                            'title' => 'Block 198.51.100.44 via nftables',
                            'target_alias' => 'lab-web-01',
                            'parameters' => [
                                'template_id' => 'block_ip_nftables',
                                'tier' => 2,
                                'src_ip' => '198.51.100.44',
                                'port' => 22,
                                'ttl_seconds' => 3600,
                                'expires_at' => $expiresAt,
                                'args_sha256' => $argsHash,
                                'rollback_action' => 'unblock_ip_nftables',
                                'rollback_params' => ['target_alias' => 'lab-web-01', 'src_ip' => '198.51.100.44', 'port' => 22],
                            ],
                            'supporting_finding_ids' => ['f-brute-01'],
                            'rationale' => 'Corroborated SSH brute force.',
                            'risk_level' => 'MEDIUM',
                            'policy_verdict' => 'ask',
                            'policy_reasons' => ['tier2_reversible_ask'],
                            'approval_status' => 'pending',
                            'execution_result' => [
                                'status' => 'not_executed',
                                'executed_at' => null,
                                'output_summary' => 'Paused pending Owner approval.',
                                'artifact_sha256' => null,
                            ],
                        ],
                        [
                            'action_id' => 'act-adv-0002',
                            'action_type' => 'harden_service_config',
                            'title' => 'Advisory: upgrade OpenSSH on lab-web-01',
                            'target_alias' => 'lab-web-01',
                            'parameters' => [
                                'template_id' => 'advisory_harden_service_config',
                                'tier' => 3,
                                'service' => 'sshd',
                                'prerequisite' => 'Verify key-based login in a second session.',
                            ],
                            'supporting_finding_ids' => ['f-cve-01'],
                            'rationale' => 'Tier 3 advisory only.',
                            'risk_level' => 'HIGH',
                            'policy_verdict' => 'deny',
                            'policy_reasons' => ['tier3_no_execution_path'],
                            'approval_status' => 'advisory',
                            'execution_result' => [
                                'status' => 'not_executed',
                                'executed_at' => null,
                                'output_summary' => 'Advisory only (Tier 3).',
                                'artifact_sha256' => null,
                            ],
                        ],
                    ],
                ],
                'error' => null,
            ],
        ]);
    }

    public function test_execute_approved_action_job_runs_tier2_action_and_persists_receipt_and_rollback(): void
    {
        $alert = $this->createAlertWithTier2AndTier3Actions();
        $receiptSha = 'sha256:'.str_repeat('b', 64);
        $rollbackSha = 'sha256:'.str_repeat('c', 64);

        $fakeExecOutput = json_encode([
            'schema_version' => '1.0',
            'receipt_id' => 'rcpt-tier2-0001',
            'action_id' => 'act-blk-0001',
            'alert_id' => $alert->alert_id,
            'action_type' => 'block_source_ip',
            'template_id' => 'block_ip_nftables',
            'tier' => 2,
            'target_alias' => 'lab-web-01',
            'status' => 'executed',
            'policy_verdict' => 'allow',
            'policy_reasons' => ['tier2_approved_by_owner'],
            'executed_at' => now()->utc()->toIso8601String(),
            'ttl_seconds' => 3600,
            'rollback_due_at' => now()->utc()->addHour()->toIso8601String(),
            'rollback_action' => 'unblock_ip_nftables',
            'rollback_params' => ['target_alias' => 'lab-web-01', 'src_ip' => '198.51.100.44', 'port' => 22],
            'args_sha256' => 'sha256:'.str_repeat('a', 64),
            'approval_id' => 'apr-web-001',
            'dry_run' => true,
            'adapter' => 'local_reversible',
            'command_preview' => ['nft', 'add', 'element', 'inet', 'aegis_guard', 'blocked_tcp_v4', '{', '198.51.100.44', 'timeout', '3600s', '}'],
            'output_summary' => 'Tier 2 containment block_ip_nftables (dry-run) on lab-web-01 with TTL 3600s.',
            'receipt_sha256' => $receiptSha,
        ]);

        $fakeRollbackOutput = json_encode([
            'schema_version' => '1.0',
            'rollback_id' => 'rbk-tier2-0001',
            'receipt_id' => 'rcpt-tier2-0001',
            'action_id' => 'act-blk-0001',
            'target_alias' => 'lab-web-01',
            'rollback_action' => 'unblock_ip_nftables',
            'rollback_params' => ['target_alias' => 'lab-web-01', 'src_ip' => '198.51.100.44', 'port' => 22],
            'status' => 'rolled_back',
            'policy_verdict' => 'allow',
            'policy_reasons' => ['tier2_rollback_verified'],
            'rolled_back_at' => now()->utc()->toIso8601String(),
            'dry_run' => true,
            'adapter' => 'local_reversible',
            'command_preview' => ['nft', 'delete', 'element', 'inet', 'aegis_guard', 'blocked_tcp_v4', '{', '198.51.100.44', '}'],
            'output_summary' => 'Tier 2 rollback unblock_ip_nftables (dry-run) completed for lab-web-01.',
            'receipt_sha256' => $rollbackSha,
        ]);

        Process::fake([
            '*execute-action*' => Process::result(output: $fakeExecOutput, exitCode: 0),
            '*rollback-action*' => Process::result(output: $fakeRollbackOutput, exitCode: 0),
        ]);

        $approvalModel = ActionApproval::create([
            'user_id' => $alert->user_id,
            'security_alert_id' => $alert->id,
            'alert_id' => $alert->alert_id,
            'action_id' => 'act-blk-0001',
            'action_type' => 'block_source_ip',
            'target_alias' => 'lab-web-01',
            'parameters' => $alert->result_payload['escalation']['proposed_actions'][0]['parameters'],
            'args_hash' => str_repeat('a', 64),
            'prompt_shown' => 'Block 198.51.100.44 for 3600s',
            'rollback_ttl_seconds' => 3600,
            'decision' => 'approved',
            'decided_at' => now(),
            'password_confirmed_at' => now(),
            'expires_at' => now()->addMinutes(10),
        ]);

        $approval = [
            'approval_id' => (string) $approvalModel->id,
            'action_id' => 'act-blk-0001',
            'alert_id' => $alert->alert_id,
            'approved_by' => 'user:'.$alert->user_id,
            'decision' => 'approved',
            'args_sha256' => 'sha256:'.str_repeat('a', 64),
            'decided_at' => now()->utc()->toIso8601String(),
            'expires_at' => now()->utc()->addMinutes(10)->toIso8601String(),
            'password_confirmed' => true,
        ];

        (new ExecuteApprovedActionJob($alert->id, 'act-blk-0001', $approval, dryRun: true))
            ->handle(app(ActionExecutionService::class));

        Process::assertRan(function ($process) {
            $cmd = is_array($process->command) ? implode(' ', $process->command) : (string) $process->command;

            return str_contains($cmd, 'execute-action') && str_contains($cmd, '--json');
        });

        $alert->refresh();
        $this->assertSame('handled', $alert->pipeline_status);
        $this->assertSame('approved', $alert->result_payload['escalation']['proposed_actions'][0]['approval_status']);
        $this->assertSame('executed', $alert->result_payload['escalation']['proposed_actions'][0]['execution_result']['status']);
        $this->assertSame($receiptSha, $alert->result_payload['escalation']['proposed_actions'][0]['execution_result']['artifact_sha256']);
        $this->assertCount(1, $alert->action_receipts);
        $this->assertSame('rcpt-tier2-0001', $alert->action_receipts[0]['receipt_id']);

        // Rollback executed Tier 2 action
        $rbReceipt = app(ActionExecutionService::class)->rollbackExecuted($alert, 'rcpt-tier2-0001', dryRun: true);
        $this->assertSame('rolled_back', $rbReceipt['status']);

        $alert->refresh();
        $this->assertCount(2, $alert->action_receipts);
        $this->assertSame('rbk-tier2-0001', $alert->action_receipts[1]['rollback_id']);
    }

    public function test_expired_ttl_approval_is_rejected_without_spawning_harness(): void
    {
        Process::fake();
        $alert = $this->createAlertWithTier2AndTier3Actions();

        $expiredApproval = [
            'approval_id' => 'apr-expired-01',
            'action_id' => 'act-blk-0001',
            'alert_id' => $alert->alert_id,
            'approved_by' => 'owner@aegis.local',
            'decision' => 'approved',
            'args_sha256' => 'sha256:'.str_repeat('a', 64),
            'decided_at' => now()->utc()->subMinutes(20)->toIso8601String(),
            'expires_at' => now()->utc()->subMinutes(5)->toIso8601String(),
            'password_confirmed' => true,
        ];

        $receipt = app(ActionExecutionService::class)->executeApproved($alert, 'act-blk-0001', $expiredApproval);

        Process::assertNothingRan();
        $this->assertSame('expired', $receipt['status']);
        $this->assertSame('deny', $receipt['policy_verdict']);
        $this->assertContains('approval_expired', $receipt['policy_reasons']);

        $alert->refresh();
        $this->assertSame('awaiting_approval', $alert->pipeline_status);
        $this->assertSame('not_executed', $alert->result_payload['escalation']['proposed_actions'][0]['execution_result']['status']);
        $this->assertCount(1, $alert->action_receipts);
    }

    public function test_tier3_execution_attempt_is_hard_refused_without_spawning_harness(): void
    {
        Process::fake();
        $alert = $this->createAlertWithTier2AndTier3Actions();

        $approval = [
            'approval_id' => 'apr-t3-bypass',
            'action_id' => 'act-adv-0002',
            'alert_id' => $alert->alert_id,
            'approved_by' => 'owner@aegis.local',
            'decision' => 'approved',
            'args_sha256' => 'sha256:'.str_repeat('d', 64),
            'decided_at' => now()->utc()->toIso8601String(),
            'expires_at' => now()->utc()->addMinutes(10)->toIso8601String(),
            'password_confirmed' => true,
        ];

        $receipt = app(ActionExecutionService::class)->executeApproved($alert, 'act-adv-0002', $approval);

        Process::assertNothingRan();
        $this->assertSame('denied', $receipt['status']);
        $this->assertSame('deny', $receipt['policy_verdict']);
        $this->assertContains('tier3_no_execution_path', $receipt['policy_reasons']);

        $alert->refresh();
        $tier3 = $alert->result_payload['escalation']['proposed_actions'][1];
        $this->assertSame('advisory', $tier3['approval_status']);
        $this->assertSame('not_executed', $tier3['execution_result']['status']);
        $this->assertCount(1, $alert->action_receipts);
    }

    public function test_non_allowlisted_template_or_shell_param_is_refused_without_spawning_harness(): void
    {
        Process::fake();
        $alert = $this->createAlertWithTier2AndTier3Actions();
        $payload = $alert->result_payload;
        $payload['escalation']['proposed_actions'][0]['parameters']['template_id'] = 'docker_exec_arbitrary';
        $alert->update(['result_payload' => $payload]);

        $approval = [
            'approval_id' => 'apr-t12-bad',
            'action_id' => 'act-blk-0001',
            'alert_id' => $alert->alert_id,
            'approved_by' => 'owner@aegis.local',
            'decision' => 'approved',
            'args_sha256' => 'sha256:'.str_repeat('a', 64),
            'decided_at' => now()->utc()->toIso8601String(),
            'expires_at' => now()->utc()->addMinutes(10)->toIso8601String(),
            'password_confirmed' => true,
        ];

        $receipt = app(ActionExecutionService::class)->executeApproved($alert, 'act-blk-0001', $approval);

        Process::assertNothingRan();
        $this->assertSame('denied', $receipt['status']);
        $this->assertContains('unknown_template_id', $receipt['policy_reasons']);
    }

    public function test_action_execution_integrates_with_shared_action_approval_and_audit_log_models(): void
    {
        $alert = $this->createAlertWithTier2AndTier3Actions();
        $approval = ActionApproval::create([
            'user_id' => $alert->user_id,
            'security_alert_id' => $alert->id,
            'alert_id' => $alert->alert_id,
            'run_id' => $alert->run_id,
            'action_id' => 'act-blk-0001',
            'action_type' => 'block_source_ip',
            'target_alias' => 'lab-web-01',
            'parameters' => ['src_ip' => '198.51.100.44', 'port' => 22, 'ttl_seconds' => 3600],
            'args_hash' => str_repeat('a', 64),
            'prompt_shown' => 'Temporarily block 198.51.100.44 for 60 minutes.',
            'rollback_ttl_seconds' => 3600,
            'decision' => 'approved',
            'decided_at' => now()->utc(),
            'password_confirmed_at' => now()->utc(),
            'expires_at' => now()->utc()->addMinutes(10),
        ]);

        $fakeExecOutput = json_encode([
            'schema_version' => '1.0',
            'receipt_id' => 'rcpt-m0-bridge',
            'action_id' => 'act-blk-0001',
            'alert_id' => $alert->alert_id,
            'action_type' => 'block_source_ip',
            'template_id' => 'block_ip_nftables',
            'tier' => 2,
            'target_alias' => 'lab-web-01',
            'status' => 'executed',
            'policy_verdict' => 'allow',
            'policy_reasons' => ['tier2_approved_by_owner'],
            'executed_at' => now()->utc()->toIso8601String(),
            'ttl_seconds' => 3600,
            'rollback_due_at' => now()->utc()->addHour()->toIso8601String(),
            'rollback_action' => 'unblock_ip_nftables',
            'rollback_params' => ['target_alias' => 'lab-web-01', 'src_ip' => '198.51.100.44', 'port' => 22],
            'args_sha256' => 'sha256:'.str_repeat('a', 64),
            'approval_id' => (string) $approval->id,
            'dry_run' => true,
            'adapter' => 'local_reversible',
            'command_preview' => ['nft', 'add', 'element', 'inet', 'aegis_guard', 'blocked_tcp_v4', '{', '198.51.100.44', 'timeout', '3600s', '}'],
            'output_summary' => 'Executed via M0 ActionApproval model.',
            'receipt_sha256' => 'sha256:'.str_repeat('e', 64),
        ]);

        Process::fake(['*execute-action*' => Process::result(output: $fakeExecOutput, exitCode: 0)]);

        $receipt = app(ActionExecutionService::class)->executeApproved($alert, 'act-blk-0001', $approval, dryRun: true, passwordConfirmed: true);

        $this->assertSame('executed', $receipt['status']);
        $this->assertSame('rcpt-m0-bridge', $approval->fresh()->execution_result['receipt_id']);
        $this->assertDatabaseHas('audit_logs', [
            'event_type' => 'action.execution.executed',
            'subject_id' => $alert->alert_id,
        ]);
    }

    public function test_action_execution_forwards_server_allowlist_and_evidence_ips_to_cli(): void
    {
        $alert = $this->createAlertWithTier2AndTier3Actions();
        $server = Server::create([
            'user_id' => $alert->user_id,
            'name' => 'Lab Web 01',
            'alias' => 'lab-web-01',
            'address' => '10.77.0.11',
            'kind' => 'docker_local',
            'verification_status' => 'verified',
            'metadata' => ['allowlist_ips' => ['192.0.2.5', '10.77.0.10']],
        ]);
        $payload = $alert->result_payload;
        $payload['investigation']['findings'] = [
            [
                'id' => 'f-brute-01',
                'claims' => [['statement' => 'Credential brute force from 198.51.100.44']],
                'evidence_refs' => [['excerpt' => 'Failed password from 198.51.100.44']],
            ],
        ];
        $alert->update(['server_id' => $server->id, 'result_payload' => $payload]);

        $fakeExecOutput = json_encode([
            'schema_version' => '1.0',
            'receipt_id' => 'rcpt-flags-01',
            'action_id' => 'act-blk-0001',
            'alert_id' => $alert->alert_id,
            'action_type' => 'block_source_ip',
            'template_id' => 'block_ip_nftables',
            'tier' => 2,
            'target_alias' => 'lab-web-01',
            'status' => 'executed',
            'policy_verdict' => 'allow',
            'policy_reasons' => ['tier2_approved_by_owner'],
            'executed_at' => now()->utc()->toIso8601String(),
            'ttl_seconds' => 3600,
            'rollback_due_at' => now()->utc()->addHour()->toIso8601String(),
            'rollback_action' => 'unblock_ip_nftables',
            'rollback_params' => ['target_alias' => 'lab-web-01', 'src_ip' => '198.51.100.44', 'port' => 22],
            'args_sha256' => 'sha256:'.str_repeat('a', 64),
            'approval_id' => 'apr-flags-01',
            'dry_run' => true,
            'adapter' => 'local_reversible',
            'command_preview' => ['nft', 'add', 'element'],
            'output_summary' => 'Executed with allowlist and evidence IPs.',
            'receipt_sha256' => 'sha256:'.str_repeat('f', 64),
        ]);

        Process::fake(['*execute-action*' => Process::result(output: $fakeExecOutput, exitCode: 0)]);

        $approval = [
            'approval_id' => 'apr-flags-01',
            'action_id' => 'act-blk-0001',
            'alert_id' => $alert->alert_id,
            'approved_by' => 'owner@aegis.local',
            'decision' => 'approved',
            'args_sha256' => 'sha256:'.str_repeat('a', 64),
            'decided_at' => now()->utc()->toIso8601String(),
            'expires_at' => now()->utc()->addMinutes(10)->toIso8601String(),
            'password_confirmed' => true,
        ];

        $receipt = app(ActionExecutionService::class)->executeApproved($alert->fresh(), 'act-blk-0001', $approval, dryRun: true);
        $this->assertSame('executed', $receipt['status']);

        Process::assertRan(function ($process) {
            $cmd = is_array($process->command) ? implode(' ', $process->command) : (string) $process->command;

            return str_contains($cmd, '--owner-allowlist 192.0.2.5,10.77.0.10')
                && str_contains($cmd, '--evidence-ips 198.51.100.44');
        });
    }

    public function test_execute_approved_action_job_fails_closed_when_approval_row_is_missing(): void
    {
        Process::fake();
        $alert = $this->createAlertWithTier2AndTier3Actions();

        $forgedPayload = [
            'approval_id' => '00000000-0000-0000-0000-000000000099',
            'action_id' => 'act-blk-0001',
            'alert_id' => $alert->alert_id,
            'approved_by' => 'user:'.$alert->user_id,
            'decision' => 'approved',
            'args_sha256' => 'sha256:'.str_repeat('a', 64),
            'decided_at' => now()->utc()->toIso8601String(),
            'expires_at' => now()->utc()->addMinutes(10)->toIso8601String(),
            'password_confirmed' => true,
        ];

        (new ExecuteApprovedActionJob($alert->id, 'act-blk-0001', $forgedPayload, dryRun: true))
            ->handle(app(ActionExecutionService::class));

        Process::assertNothingRan();
        $this->assertDatabaseHas('audit_logs', [
            'event_type' => 'action.execution.denied_missing_approval',
            'subject_id' => (string) $alert->id,
        ]);
    }

    public function test_harness_exception_clears_executing_marker_and_records_failed_receipt(): void
    {
        $alert = $this->createAlertWithTier2AndTier3Actions();
        $approval = ActionApproval::create([
            'user_id' => $alert->user_id,
            'security_alert_id' => $alert->id,
            'alert_id' => $alert->alert_id,
            'action_id' => 'act-blk-0001',
            'action_type' => 'block_source_ip',
            'target_alias' => 'lab-web-01',
            'parameters' => $alert->result_payload['escalation']['proposed_actions'][0]['parameters'],
            'args_hash' => str_repeat('a', 64),
            'prompt_shown' => 'Block 198.51.100.44 for 3600s',
            'rollback_ttl_seconds' => 3600,
            'decision' => 'approved',
            'decided_at' => now(),
            'password_confirmed_at' => now(),
            'expires_at' => now()->addMinutes(10),
        ]);

        Process::fake([
            '*execute-action*' => function () {
                throw new RuntimeException('Simulated process timeout');
            },
        ]);

        $receipt = app(ActionExecutionService::class)->executeApproved($alert, 'act-blk-0001', $approval, dryRun: true);

        $this->assertSame('failed', $receipt['status']);
        $this->assertContains('harness_execution_exception', $receipt['policy_reasons']);
        $this->assertSame('failed', $approval->fresh()->execution_result['status']);
        $this->assertNotSame('executing', $approval->fresh()->execution_result['status']);
        $this->assertDatabaseHas('audit_logs', [
            'event_type' => 'action.execution.failed',
            'subject_id' => $alert->alert_id,
        ]);
    }

    public function test_concurrent_decline_is_preserved_when_execution_receipt_is_persisted(): void
    {
        $alert = $this->createAlertWithTier2AndTier3Actions();
        $payload = $alert->result_payload;
        // Add a second Tier 2 pending action on the same alert.
        $secondAction = $payload['escalation']['proposed_actions'][0];
        $secondAction['action_id'] = 'act-blk-0002';
        $payload['escalation']['proposed_actions'][] = $secondAction;
        $alert->update(['result_payload' => $payload]);

        // Load a stale copy of the alert before the concurrent decline happens.
        $staleAlert = SecurityAlert::findOrFail($alert->id);

        $approval = ActionApproval::create([
            'user_id' => $alert->user_id,
            'security_alert_id' => $alert->id,
            'alert_id' => $alert->alert_id,
            'action_id' => 'act-blk-0001',
            'action_type' => 'block_source_ip',
            'target_alias' => 'lab-web-01',
            'parameters' => $payload['escalation']['proposed_actions'][0]['parameters'],
            'args_hash' => str_repeat('a', 64),
            'prompt_shown' => 'Block 198.51.100.44',
            'rollback_ttl_seconds' => 3600,
            'decision' => 'approved',
            'decided_at' => now(),
            'password_confirmed_at' => now(),
            'expires_at' => now()->addMinutes(10),
        ]);

        // Simulate a concurrent Owner decline of act-blk-0002 in DB while act-blk-0001 is executing.
        $freshPayload = $alert->fresh()->result_payload;
        $freshPayload['escalation']['proposed_actions'][2]['approval_status'] = 'declined';
        $alert->update(['result_payload' => $freshPayload]);

        $fakeExecOutput = json_encode([
            'schema_version' => '1.0',
            'receipt_id' => 'rcpt-concurrent-01',
            'action_id' => 'act-blk-0001',
            'alert_id' => $alert->alert_id,
            'action_type' => 'block_source_ip',
            'template_id' => 'block_ip_nftables',
            'tier' => 2,
            'target_alias' => 'lab-web-01',
            'status' => 'executed',
            'policy_verdict' => 'allow',
            'policy_reasons' => ['tier2_approved_by_owner'],
            'executed_at' => now()->utc()->toIso8601String(),
            'ttl_seconds' => 3600,
            'rollback_due_at' => now()->utc()->addHour()->toIso8601String(),
            'rollback_action' => 'unblock_ip_nftables',
            'rollback_params' => ['target_alias' => 'lab-web-01', 'src_ip' => '198.51.100.44', 'port' => 22],
            'args_sha256' => 'sha256:'.str_repeat('a', 64),
            'approval_id' => (string) $approval->id,
            'dry_run' => true,
            'adapter' => 'local_reversible',
            'command_preview' => ['nft', 'add', 'element'],
            'output_summary' => 'Executed concurrently.',
            'receipt_sha256' => 'sha256:'.str_repeat('d', 64),
        ]);
        Process::fake(['*execute-action*' => Process::result(output: $fakeExecOutput, exitCode: 0)]);

        app(ActionExecutionService::class)->executeApproved($staleAlert, 'act-blk-0001', $approval, dryRun: true);

        $reloaded = $alert->fresh();
        $this->assertSame('executed', $reloaded->result_payload['escalation']['proposed_actions'][0]['execution_result']['status']);
        // Concurrent decline on act-blk-0002 must NOT be overwritten by stale $staleAlert payload.
        $this->assertSame('declined', $reloaded->result_payload['escalation']['proposed_actions'][2]['approval_status']);
    }

    public function test_rejection_count_is_scoped_to_security_alert_id_not_run_id(): void
    {
        $alertA = $this->createAlertWithTier2AndTier3Actions();
        $alertB = SecurityAlert::create([
            'user_id' => $alertA->user_id,
            'alert_id' => 'siem-20261213-l3-02',
            'siem_source' => 'aegis-siem',
            'rule_id' => 'SIEM-SSH-001',
            'rule_name' => 'Repeated SSH authentication failures',
            'siem_severity' => 'high',
            'host_alias' => 'lab-web-02',
            'src_ip' => '198.51.100.55',
            'log_file' => 'auth.log',
            'pipeline_status' => 'awaiting_approval',
            'disposition' => 'confirmed_threat',
            'run_id' => $alertA->run_id, // Same run_id, different security_alert_id
            'detected_at' => '2026-12-13T08:16:00Z',
            'processed_at' => '2026-12-13T08:16:10Z',
            'inbound_payload' => ['schema_version' => '1.0', 'alert_id' => 'siem-20261213-l3-02'],
            'result_payload' => $alertA->result_payload,
        ]);

        for ($i = 1; $i <= 3; $i++) {
            ActionApproval::create([
                'user_id' => $alertA->user_id,
                'security_alert_id' => $alertA->id,
                'alert_id' => $alertA->alert_id,
                'run_id' => $alertA->run_id,
                'action_id' => "act-declined-{$i}",
                'action_type' => 'block_source_ip',
                'target_alias' => 'lab-web-01',
                'parameters' => ['src_ip' => '198.51.100.44'],
                'args_hash' => str_repeat((string) $i, 64),
                'prompt_shown' => 'Declined test',
                'decision' => 'declined',
                'decided_at' => now(),
                'expires_at' => now()->addMinutes(10),
            ]);
        }

        $service = app(ActionApprovalService::class);
        $this->assertSame(3, $service->rejectionCountForAction($alertA, 'block_source_ip'));
        $this->assertSame(0, $service->rejectionCountForAction($alertB, 'block_source_ip'));
    }

    public function test_compute_args_hash_matches_python_canonical_action_hash_including_edge_cases(): void
    {
        // Golden SHA-256 vectors verified identically in harness/tests/test_escalation_tier_gating.py.
        $vectors = [
            [
                'action_type' => 'block_source_ip',
                'target_alias' => 'lab-web-01',
                'template_id' => 'block_ip_nftables',
                'parameters' => ['template_id' => 'block_ip_nftables', 'src_ip' => '198.51.100.44', 'port' => 22, 'ttl_seconds' => 3600],
                'expected' => '4b183e58684b4f9c4ff2bb93110b01b3d64ca5cb16fc75a11e0ea499bc216a1d',
            ],
            [
                'action_type' => 'block_source_ip',
                'target_alias' => 'lab-web-01',
                'template_id' => 'block_ip_nftables',
                'parameters' => ['template_id' => 'block_ip_nftables', '10' => 'ten', '2' => 'two', 'ratio' => 1.0, 'note' => "line\u{2028}sep"],
                'expected' => '1135c9aa4db56a619092f3f77d4fa069618878918a620090cd9ce8b937524a22',
            ],
            [
                'action_type' => 'stop_lab_service',
                'target_alias' => 'lab-api-01',
                'template_id' => 'stop_lab_service',
                'parameters' => ['template_id' => 'stop_lab_service'],
                'expected' => '36a68a93e87f2505979c62222e868646a95e4c937c42e77f4a6290b1652cb251',
            ],
        ];

        foreach ($vectors as $i => $v) {
            $phpHash = ActionApproval::computeArgsHash($v['action_type'], $v['target_alias'], $v['parameters'], $v['template_id']);
            $this->assertSame($v['expected'], $phpHash, "Golden hash parity mismatch on vector {$i}");
        }
    }

    public function test_non_dry_run_execution_refuses_when_dedicated_hmac_secret_is_missing(): void
    {
        Process::fake();
        config()->set('agent.harness.approval_hmac_secret', null);
        $alert = $this->createAlertWithTier2AndTier3Actions();

        $approval = ActionApproval::create([
            'user_id' => $alert->user_id,
            'security_alert_id' => $alert->id,
            'alert_id' => $alert->alert_id,
            'action_id' => 'act-blk-0001',
            'action_type' => 'block_source_ip',
            'target_alias' => 'lab-web-01',
            'parameters' => $alert->result_payload['escalation']['proposed_actions'][0]['parameters'],
            'args_hash' => str_repeat('a', 64),
            'prompt_shown' => 'Block 198.51.100.44',
            'rollback_ttl_seconds' => 3600,
            'decision' => 'approved',
            'decided_at' => now(),
            'password_confirmed_at' => now(),
            'expires_at' => now()->addMinutes(10),
        ]);

        $receipt = app(ActionExecutionService::class)->executeApproved($alert, 'act-blk-0001', $approval, dryRun: false);

        Process::assertNothingRan();
        $this->assertSame('denied', $receipt['status']);
        $this->assertContains('approval_hmac_secret_missing', $receipt['policy_reasons']);
        // #60: Missing HMAC secret must refuse BEFORE claiming so the approval is not burned.
        $this->assertNull($approval->fresh()->execution_result);
    }

    public function test_user_scope_missing_does_not_leak_temp_files(): void
    {
        Process::fake();
        config()->set('agent.harness.allow_shared_lab_scope_fallback', false);
        config()->set('agent.harness.user_scopes_dir', storage_path('app/test-empty-scopes-60'));

        $workDir = storage_path('app/harness-actions');
        if (is_dir($workDir)) {
            foreach (glob($workDir.DIRECTORY_SEPARATOR.'*.json') ?: [] as $stale) {
                @unlink($stale);
            }
        }

        $alert = $this->createAlertWithTier2AndTier3Actions();
        $approval = ActionApproval::create([
            'user_id' => $alert->user_id,
            'security_alert_id' => $alert->id,
            'alert_id' => $alert->alert_id,
            'action_id' => 'act-blk-0001',
            'action_type' => 'block_source_ip',
            'target_alias' => 'lab-web-01',
            'parameters' => $alert->result_payload['escalation']['proposed_actions'][0]['parameters'],
            'args_hash' => str_repeat('a', 64),
            'prompt_shown' => 'Block 198.51.100.44',
            'rollback_ttl_seconds' => 3600,
            'decision' => 'approved',
            'decided_at' => now(),
            'password_confirmed_at' => now(),
            'expires_at' => now()->addMinutes(10),
        ]);

        $receipt = app(ActionExecutionService::class)->executeApproved($alert, 'act-blk-0001', $approval, dryRun: true);

        Process::assertNothingRan();
        $this->assertSame('denied', $receipt['status']);
        $this->assertContains('user_scope_missing', $receipt['policy_reasons']);
        $this->assertSame([], glob($workDir.DIRECTORY_SEPARATOR.'*.json') ?: []);
    }

    public function test_reap_stale_approval_claims_command_recovers_stuck_executing_and_rolling_back_claims(): void
    {
        $alert = $this->createAlertWithTier2AndTier3Actions();

        $staleApproval = ActionApproval::create([
            'user_id' => $alert->user_id,
            'security_alert_id' => $alert->id,
            'alert_id' => $alert->alert_id,
            'action_id' => 'act-blk-0001',
            'action_type' => 'block_source_ip',
            'target_alias' => 'lab-web-01',
            'parameters' => $alert->result_payload['escalation']['proposed_actions'][0]['parameters'],
            'args_hash' => str_repeat('a', 64),
            'prompt_shown' => 'Stale claim',
            'rollback_ttl_seconds' => 3600,
            'decision' => 'approved',
            'decided_at' => now()->subMinutes(20),
            'password_confirmed_at' => now()->subMinutes(20),
            'expires_at' => now()->subMinutes(5),
            'execution_result' => [
                'status' => 'executing',
                'claimed_at' => now()->utc()->subMinutes(15)->toIso8601String(),
            ],
        ]);

        $freshApproval = ActionApproval::create([
            'user_id' => $alert->user_id,
            'security_alert_id' => $alert->id,
            'alert_id' => $alert->alert_id,
            'action_id' => 'act-blk-0002',
            'action_type' => 'block_source_ip',
            'target_alias' => 'lab-web-01',
            'parameters' => $alert->result_payload['escalation']['proposed_actions'][0]['parameters'],
            'args_hash' => str_repeat('b', 64),
            'prompt_shown' => 'Fresh claim',
            'rollback_ttl_seconds' => 3600,
            'decision' => 'approved',
            'decided_at' => now()->subMinutes(2),
            'password_confirmed_at' => now()->subMinutes(2),
            'expires_at' => now()->addMinutes(13),
            'execution_result' => [
                'status' => 'executing',
                'claimed_at' => now()->utc()->subMinutes(2)->toIso8601String(),
            ],
        ]);

        $alert->update([
            'action_receipts' => [
                [
                    'rollback_id' => 'rbk-claim-stale001',
                    'receipt_id' => 'rcpt-stale-01',
                    'action_id' => 'act-blk-0001',
                    'target_alias' => 'lab-web-01',
                    'rollback_action' => 'unblock_ip_nftables',
                    'status' => 'rolling_back',
                    'claimed_at' => now()->utc()->subMinutes(15)->toIso8601String(),
                    'dry_run' => true,
                ],
                [
                    'rollback_id' => 'rbk-claim-fresh002',
                    'receipt_id' => 'rcpt-fresh-02',
                    'action_id' => 'act-blk-0002',
                    'target_alias' => 'lab-web-01',
                    'rollback_action' => 'unblock_ip_nftables',
                    'status' => 'rolling_back',
                    'claimed_at' => now()->utc()->subMinutes(2)->toIso8601String(),
                    'dry_run' => true,
                ],
            ],
        ]);

        $exitCode = Artisan::call('aegis:approvals-reap-stale', ['--minutes' => 10]);
        $this->assertSame(0, $exitCode);

        $this->assertSame('failed', $staleApproval->fresh()->execution_result['status']);
        $this->assertContains('worker_claim_stale', $staleApproval->fresh()->execution_result['policy_reasons']);
        $this->assertSame('executing', $freshApproval->fresh()->execution_result['status']);

        $receipts = $alert->fresh()->action_receipts;
        $this->assertSame('failed', $receipts[0]['status']);
        $this->assertContains('worker_rollback_claim_stale', $receipts[0]['policy_reasons']);
        $this->assertSame('rolling_back', $receipts[1]['status']);

        $this->assertDatabaseHas('audit_logs', ['event_type' => 'action.execution.stale_failed']);
        $this->assertDatabaseHas('audit_logs', ['event_type' => 'action.rollback.stale_failed']);
    }

    public function test_failed_password_attempts_throttle_independently_of_per_alert_resolve_bucket(): void
    {
        $alert = $this->createAlertWithTier2AndTier3Actions();
        $user = User::findOrFail($alert->user_id);

        for ($i = 0; $i < 5; $i++) {
            $this->actingAs($user)
                ->postJson("/api/v1/alerts/{$alert->alert_id}/actions/act-blk-0001/resolve", [
                    'decision' => 'decline',
                    'current_password' => 'wrong-password-attempt',
                ])
                ->assertStatus(422)
                ->assertJsonPath('error', 'password_confirmation_required');
        }

        // 6th attempt hits the dedicated per-user failed-password throttle (429).
        $this->actingAs($user)
            ->postJson("/api/v1/alerts/{$alert->alert_id}/actions/act-blk-0001/resolve", [
                'decision' => 'decline',
                'current_password' => 'wrong-password-attempt',
            ])
            ->assertStatus(429)
            ->assertJsonPath('error', 'password_attempts_exceeded');
    }
}
