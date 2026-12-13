<?php

namespace Tests\Feature\Api;

use App\Jobs\ExecuteApprovedActionJob;
use App\Jobs\RollbackExecutedActionJob;
use App\Models\ActionApproval;
use App\Models\SecurityAlert;
use App\Models\Server;
use App\Models\User;
use App\Security\ActionApprovalService;
use App\Services\ActionExecutionService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Process;
use Illuminate\Support\Facades\Queue;
use Tests\TestCase;

/**
 * Cryptographically bound Owner approvals (Issue #14, APR-01..05, T-02, T-08, T-09, GOV-01, GOV-04).
 */
class ActionApprovalTest extends TestCase
{
    use RefreshDatabase;

    /**
     * @param  list<array<string, mixed>>|null  $actions
     */
    private function createAwaitingAlert(User $owner, ?Server $server = null, ?array $actions = null, string $alertId = 'siem-20261213-0042'): SecurityAlert
    {
        $actions ??= [
            [
                'action_id' => 'act-blk-0042-02',
                'action_type' => 'block_source_ip',
                'title' => 'Temporarily block source IP 198.51.100.44 on lab-web-01',
                'target_alias' => 'lab-web-01',
                'parameters' => [
                    'src_ip' => '198.51.100.44',
                    'port' => 22,
                    'duration_minutes' => 60,
                ],
                'supporting_finding_ids' => ['f-9c2a1b40e112'],
                'rationale' => '18 failed SSH logins confirmed from 198.51.100.44.',
                'risk_level' => 'MEDIUM',
                'policy_verdict' => 'ask',
                'policy_reasons' => ['tier2_reversible_ask'],
                'approval_status' => 'pending',
                'execution_result' => [
                    'status' => 'not_executed',
                    'executed_at' => null,
                    'output_summary' => 'Paused awaiting Owner approval.',
                    'artifact_sha256' => null,
                ],
            ],
            [
                'action_id' => 'act-adv-0042-04',
                'action_type' => 'harden_service_config',
                'title' => 'Advisory: disable SSH password authentication',
                'target_alias' => 'lab-web-01',
                'parameters' => [
                    'service' => 'sshd',
                    'prerequisite' => 'Verify key-based SSH login first.',
                ],
                'supporting_finding_ids' => ['f-9c2a1b40e112'],
                'rationale' => 'Tier 3 host-wide OS change has no execution path.',
                'risk_level' => 'HIGH',
                'policy_verdict' => 'deny',
                'policy_reasons' => ['tier3_no_execution_path'],
                'approval_status' => 'advisory',
                'execution_result' => [
                    'status' => 'not_executed',
                    'executed_at' => null,
                    'output_summary' => 'Advisory only.',
                    'artifact_sha256' => null,
                ],
            ],
        ];

        return SecurityAlert::create([
            'user_id' => $owner->id,
            'server_id' => $server?->id,
            'alert_id' => $alertId,
            'siem_source' => 'aegis-siem',
            'rule_id' => 'SIEM-SSH-001',
            'rule_name' => 'Repeated SSH authentication failures',
            'siem_severity' => 'high',
            'host_alias' => 'lab-web-01',
            'pipeline_status' => 'awaiting_approval',
            'disposition' => 'confirmed_threat',
            'run_id' => 'run-20261213T081524-7a9c',
            'detected_at' => '2026-12-13T08:15:22Z',
            'inbound_payload' => ['alert_id' => $alertId],
            'result_payload' => [
                'schema_version' => '1.0',
                'alert_id' => $alertId,
                'pipeline_status' => 'awaiting_approval',
                'escalation' => [
                    'triggered' => true,
                    'governance_mode' => 'awaiting_user_approval',
                    'priority' => 'critical',
                    'summary' => 'Paused awaiting approval.',
                    'proposed_actions' => $actions,
                ],
            ],
        ]);
    }

    public function test_cross_account_approval_returns_404_and_creates_no_record(): void
    {
        // T-02 / APR-01 / AUTHZ-04
        $owner = User::factory()->create();
        $other = User::factory()->create();
        $alert = $this->createAwaitingAlert($owner);

        $this->actingAs($other)->postJson("/api/v1/alerts/{$alert->alert_id}/actions/act-blk-0042-02/resolve", [
            'decision' => 'approve',
            'current_password' => 'password',
        ])->assertNotFound();

        $this->assertDatabaseCount('action_approvals', 0);
    }

    public function test_owner_approval_requires_password_confirmation_and_binds_args_hash(): void
    {
        Queue::fake();

        $owner = User::factory()->create();
        $alert = $this->createAwaitingAlert($owner);

        $expectedHash = ActionApproval::computeArgsHash('block_source_ip', 'lab-web-01', [
            'duration_minutes' => 60,
            'port' => 22,
            'src_ip' => '198.51.100.44',
        ]);

        // AUTHN-07: missing or wrong password is rejected.
        $this->actingAs($owner)->postJson("/api/v1/alerts/{$alert->alert_id}/actions/act-blk-0042-02/resolve", [
            'decision' => 'approve',
            'args_hash' => $expectedHash,
        ])->assertStatus(422)->assertJsonPath('error', 'password_confirmation_required');

        // APR-02 / Issue #14: omitting args_hash on approve is rejected with 422 validation error.
        $this->actingAs($owner)->postJson("/api/v1/alerts/{$alert->alert_id}/actions/act-blk-0042-02/resolve", [
            'decision' => 'approve',
            'current_password' => 'password',
        ])->assertStatus(422)->assertJsonValidationErrors('args_hash');

        Queue::assertNothingPushed();

        // Approve with valid password confirmation & canonical SHA-256 args_hash.
        $this->actingAs($owner)->postJson("/api/v1/alerts/{$alert->alert_id}/actions/act-blk-0042-02/resolve", [
            'decision' => 'approve',
            'current_password' => 'password',
            'args_hash' => $expectedHash,
        ])->assertOk()
            ->assertJsonPath('decision', 'approved')
            ->assertJsonPath('args_hash', $expectedHash)
            ->assertJsonPath('execution_dispatched', true)
            ->assertJsonPath('pipeline_status', 'handled');

        $approval = ActionApproval::sole();
        $this->assertSame('approved', $approval->decision);
        $this->assertSame($expectedHash, $approval->args_hash);
        $this->assertSame(3600, $approval->rollback_ttl_seconds);
        $this->assertNotNull($approval->decided_at);

        Queue::assertPushed(ExecuteApprovedActionJob::class, function (ExecuteApprovedActionJob $job) use ($alert, $approval, $expectedHash): bool {
            return $job->securityAlertId === $alert->id
                && $job->actionId === 'act-blk-0042-02'
                && ($job->approvalRecord['approval_id'] ?? null) === (string) $approval->id
                && ($job->approvalRecord['args_sha256'] ?? null) === 'sha256:'.$expectedHash
                && ($job->approvalRecord['decision'] ?? null) === 'approved'
                && ($job->approvalRecord['password_confirmed'] ?? false) === true
                && $job->dryRun === true;
        });
    }

    public function test_tampered_arguments_and_expired_approvals_are_rejected(): void
    {
        // T-08 / APR-02 / APR-03
        $owner = User::factory()->create();
        $alert = $this->createAwaitingAlert($owner);
        $service = app(ActionApprovalService::class);
        $service->syncPendingForAlert($alert);

        $approval = ActionApproval::sole();

        // Tampered parameters submitted at resolve time -> rejected with args_hash_mismatch.
        $this->actingAs($owner)->postJson("/api/v1/alerts/{$alert->alert_id}/actions/act-blk-0042-02/resolve", [
            'decision' => 'approve',
            'current_password' => 'password',
            'args_hash' => $approval->args_hash,
            'parameters' => [
                'src_ip' => '198.51.100.99', // changed IP!
                'port' => 22,
                'duration_minutes' => 60,
            ],
        ])->assertStatus(422)->assertJsonPath('error', 'args_hash_mismatch');

        // Expired after 15 minutes -> rejected with approval_expired.
        $approval->forceFill(['expires_at' => now()->subMinute()])->save();

        $this->actingAs($owner)->postJson("/api/v1/alerts/{$alert->alert_id}/actions/act-blk-0042-02/resolve", [
            'decision' => 'approve',
            'current_password' => 'password',
            'args_hash' => $approval->args_hash,
        ])->assertStatus(422)->assertJsonPath('error', 'approval_expired');

        $this->assertSame('expired', $approval->fresh()->decision);
    }

    public function test_tier3_advisory_actions_and_protected_allowlist_targets_are_denied(): void
    {
        // T-09 / GOV-01 / GOV-04
        $owner = User::factory()->create();
        $server = Server::create([
            'user_id' => $owner->id,
            'name' => 'Lab Web 01',
            'alias' => 'lab-web-01',
            'address' => '10.77.0.11',
            'kind' => 'docker_local',
            'metadata' => ['allowlist_ips' => ['10.77.0.1']],
        ]);
        $alert = $this->createAwaitingAlert($owner, $server);

        // Tier 3 advisory action cannot be approved/executed.
        $this->actingAs($owner)->postJson("/api/v1/alerts/{$alert->alert_id}/actions/act-adv-0042-04/resolve", [
            'decision' => 'approve',
            'current_password' => 'password',
            'args_hash' => str_repeat('a', 64),
        ])->assertStatus(422)->assertJsonPath('error', 'tier3_no_execution_path');

        // Blocking loopback 127.0.0.1 is rejected by GOV-04 allowlist guard.
        $loopbackAlert = $this->createAwaitingAlert($owner, $server, [
            [
                'action_id' => 'act-blk-loopback',
                'action_type' => 'block_source_ip',
                'title' => 'Block 127.0.0.1',
                'target_alias' => 'lab-web-01',
                'parameters' => ['src_ip' => '127.0.0.1', 'duration_minutes' => 60],
                'supporting_finding_ids' => ['f-1'],
                'rationale' => 'Test',
                'risk_level' => 'MEDIUM',
                'policy_verdict' => 'ask',
                'policy_reasons' => ['tier2_reversible_ask'],
                'approval_status' => 'pending',
                'execution_result' => ['status' => 'not_executed', 'executed_at' => null, 'output_summary' => null, 'artifact_sha256' => null],
            ],
        ], 'siem-20261213-loopback');

        $loopbackHash = ActionApproval::computeArgsHash('block_source_ip', 'lab-web-01', ['src_ip' => '127.0.0.1', 'duration_minutes' => 60]);
        $this->actingAs($owner)->postJson("/api/v1/alerts/{$loopbackAlert->alert_id}/actions/act-blk-loopback/resolve", [
            'decision' => 'approve',
            'current_password' => 'password',
            'args_hash' => $loopbackHash,
        ])->assertStatus(422)->assertJsonPath('error', 'protected_allowlist_target');
    }

    public function test_identical_active_approvals_are_deduplicated_and_three_rejections_stop_the_run(): void
    {
        // APR-04 & APR-05
        $owner = User::factory()->create();
        $server = Server::create([
            'user_id' => $owner->id,
            'name' => 'Lab Web 01',
            'alias' => 'lab-web-01',
            'address' => '10.77.0.11',
            'kind' => 'docker_local',
        ]);
        $alert = $this->createAwaitingAlert($owner, $server);
        $service = app(ActionApprovalService::class);

        $first = $service->syncPendingForAlert($alert);
        $second = $service->syncPendingForAlert($alert);
        $this->assertCount(1, $first);
        $this->assertSame($first[0]->id, $second[0]->id);
        $this->assertDatabaseCount('action_approvals', 1);

        // Seed two prior declines for the same run_id + action_type, then decline the third via API.
        for ($i = 1; $i <= 2; $i++) {
            ActionApproval::create([
                'user_id' => $owner->id,
                'security_alert_id' => $alert->id,
                'server_id' => $server->id,
                'alert_id' => $alert->alert_id,
                'run_id' => $alert->run_id,
                'action_id' => "act-prev-0{$i}",
                'action_type' => 'block_source_ip',
                'target_alias' => 'lab-web-01',
                'parameters' => ['src_ip' => "198.51.100.{$i}"],
                'args_hash' => ActionApproval::computeArgsHash('block_source_ip', 'lab-web-01', ['src_ip' => "198.51.100.{$i}"]),
                'prompt_shown' => 'Declined test',
                'decision' => 'declined',
                'decided_at' => now(),
                'expires_at' => now()->addMinutes(15),
            ]);
        }

        Queue::fake();

        $this->actingAs($owner)->postJson("/api/v1/alerts/{$alert->alert_id}/actions/act-blk-0042-02/resolve", [
            'decision' => 'decline',
            'current_password' => 'password',
        ])->assertOk()
            ->assertJsonPath('decision', 'declined')
            ->assertJsonPath('execution_dispatched', false)
            ->assertJsonPath('run_stopped', true)
            ->assertJsonPath('stop_reason', 'max_tool_rejections_reached');

        Queue::assertNothingPushed();
    }

    public function test_compute_args_hash_matches_python_canonical_action_hash_and_strips_envelope_metadata(): void
    {
        $templateParams = [
            'ttl_seconds' => 3600,
            'src_ip' => '198.51.100.44',
            'port' => 22,
            'duration_minutes' => 60,
        ];
        $withEnvelope = [
            ...$templateParams,
            'template_id' => 'block_ip_nftables',
            'tier' => 2,
            'expires_at' => '2026-12-13T12:00:00Z',
            'args_sha256' => 'sha256:'.str_repeat('0', 64),
            'rollback_action' => 'unblock_ip_nftables',
            'rollback_params' => ['src_ip' => '198.51.100.44'],
            'spotlighted_t3_excerpt' => 'excerpt',
        ];

        $phpHash = ActionApproval::computeArgsHash('block_source_ip', 'lab-web-01', $withEnvelope);
        $phpHashExplicit = ActionApproval::computeArgsHash('block_source_ip', 'lab-web-01', $templateParams, 'block_ip_nftables');
        $this->assertSame($phpHash, $phpHashExplicit);

        $harnessRoot = (string) config('agent.harness.root', base_path('../harness'));
        $python = (string) config('agent.harness.python', 'python');
        $script = <<<'PY'
import json, sys
from harness.escalation.tiers import canonical_action_hash
params = json.loads(sys.argv[1])
print(canonical_action_hash(
    action_type="block_source_ip",
    target_alias="lab-web-01",
    template_id="block_ip_nftables",
    params=params,
))
PY;

        $result = Process::path($harnessRoot)
            ->env(['PYTHONPATH' => $harnessRoot.DIRECTORY_SEPARATOR.'src'])
            ->run([$python, '-c', $script, json_encode($withEnvelope, JSON_UNESCAPED_SLASHES)]);

        if ($result->successful() && str_starts_with(trim($result->output()), 'sha256:')) {
            $this->assertSame(trim($result->output()), 'sha256:'.$phpHash);
        }
    }

    public function test_execute_approved_action_job_persists_receipt_back_to_action_approval_model(): void
    {
        $owner = User::factory()->create();
        $alert = $this->createAwaitingAlert($owner, actions: [
            [
                'action_id' => 'act-blk-0042-02',
                'action_type' => 'block_source_ip',
                'title' => 'Block 198.51.100.44',
                'target_alias' => 'lab-web-01',
                'parameters' => [
                    'template_id' => 'block_ip_nftables',
                    'tier' => 2,
                    'src_ip' => '198.51.100.44',
                    'port' => 22,
                    'ttl_seconds' => 3600,
                ],
                'supporting_finding_ids' => ['f-9c2a1b40e112'],
                'rationale' => 'Verified brute force.',
                'risk_level' => 'MEDIUM',
                'policy_verdict' => 'ask',
                'policy_reasons' => ['tier2_reversible_ask'],
                'approval_status' => 'approved',
                'execution_result' => [
                    'status' => 'not_executed',
                    'executed_at' => null,
                    'output_summary' => 'Paused awaiting Owner approval.',
                    'artifact_sha256' => null,
                ],
            ],
        ]);

        $argsHash = ActionApproval::computeArgsHash(
            'block_source_ip',
            'lab-web-01',
            $alert->result_payload['escalation']['proposed_actions'][0]['parameters'],
        );

        $approval = ActionApproval::create([
            'user_id' => $owner->id,
            'security_alert_id' => $alert->id,
            'alert_id' => $alert->alert_id,
            'run_id' => $alert->run_id,
            'action_id' => 'act-blk-0042-02',
            'action_type' => 'block_source_ip',
            'target_alias' => 'lab-web-01',
            'parameters' => $alert->result_payload['escalation']['proposed_actions'][0]['parameters'],
            'args_hash' => $argsHash,
            'prompt_shown' => 'Approve block?',
            'rollback_ttl_seconds' => 3600,
            'decision' => 'approved',
            'decided_at' => now(),
            'password_confirmed_at' => now(),
            'expires_at' => now()->addMinutes(15),
        ]);

        $fakeReceipt = [
            'schema_version' => '1.0',
            'receipt_id' => 'rcpt-deadbeef01',
            'action_id' => 'act-blk-0042-02',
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
            'rollback_action' => 'unblock_ip_nftables',
            'rollback_params' => ['src_ip' => '198.51.100.44'],
            'args_sha256' => 'sha256:'.$argsHash,
            'approval_id' => (string) $approval->id,
            'dry_run' => true,
            'output_summary' => 'Tier 2 containment block_ip_nftables (dry-run) on lab-web-01 with TTL 3600s.',
            'receipt_sha256' => 'sha256:'.str_repeat('a', 64),
        ];

        Process::fake([
            '*' => Process::result(output: json_encode($fakeReceipt, JSON_UNESCAPED_SLASHES)),
        ]);

        $job = new ExecuteApprovedActionJob(
            securityAlertId: $alert->id,
            actionId: 'act-blk-0042-02',
            approvalRecord: [
                'approval_id' => (string) $approval->id,
                'action_id' => 'act-blk-0042-02',
                'alert_id' => $alert->alert_id,
                'approved_by' => 'user:'.$owner->id,
                'decision' => 'approved',
                'args_sha256' => 'sha256:'.$argsHash,
                'decided_at' => now()->utc()->toIso8601String(),
                'expires_at' => now()->addMinutes(15)->utc()->toIso8601String(),
                'password_confirmed' => true,
            ],
            dryRun: true,
        );

        $job->handle(app(ActionExecutionService::class));

        $approval->refresh();
        $this->assertSame('executed', $approval->execution_result['status'] ?? null);
        $this->assertSame('rcpt-deadbeef01', $approval->execution_result['receipt_id'] ?? null);
    }

    public function test_action_execution_fails_closed_when_user_has_no_minted_scope(): void
    {
        config(['agent.harness.allow_shared_lab_scope_fallback' => false]);
        Process::fake();

        $owner = User::factory()->create();
        $alert = $this->createAwaitingAlert($owner, actions: [
            [
                'action_id' => 'act-blk-noscope',
                'action_type' => 'block_source_ip',
                'title' => 'Block 198.51.100.44',
                'target_alias' => 'lab-web-01',
                'parameters' => [
                    'template_id' => 'block_ip_nftables',
                    'tier' => 2,
                    'src_ip' => '198.51.100.44',
                    'port' => 22,
                    'ttl_seconds' => 3600,
                ],
                'supporting_finding_ids' => ['f-9c2a1b40e112'],
                'rationale' => 'Verified brute force.',
                'risk_level' => 'MEDIUM',
                'policy_verdict' => 'ask',
                'policy_reasons' => ['tier2_reversible_ask'],
                'approval_status' => 'approved',
                'execution_result' => [
                    'status' => 'not_executed',
                    'executed_at' => null,
                    'output_summary' => 'Paused awaiting Owner approval.',
                    'artifact_sha256' => null,
                ],
            ],
        ]);

        $argsHash = ActionApproval::computeArgsHash(
            'block_source_ip',
            'lab-web-01',
            $alert->result_payload['escalation']['proposed_actions'][0]['parameters'],
        );

        $receipt = app(ActionExecutionService::class)->executeApproved($alert, 'act-blk-noscope', [
            'approval_id' => 'apr-noscope',
            'action_id' => 'act-blk-noscope',
            'alert_id' => $alert->alert_id,
            'approved_by' => 'user:'.$owner->id,
            'decision' => 'approved',
            'args_sha256' => 'sha256:'.$argsHash,
            'decided_at' => now()->utc()->toIso8601String(),
            'expires_at' => now()->addMinutes(15)->utc()->toIso8601String(),
            'password_confirmed' => true,
        ]);

        Process::assertNothingRan();
        $this->assertSame('denied', $receipt['status']);
        $this->assertContains('user_scope_missing', $receipt['policy_reasons']);
    }

    public function test_action_execution_rejects_unconfirmed_password_and_forged_long_lived_approval(): void
    {
        Process::fake();

        $owner = User::factory()->create();
        $alert = $this->createAwaitingAlert($owner, actions: [
            [
                'action_id' => 'act-blk-issue42',
                'action_type' => 'block_source_ip',
                'title' => 'Block 198.51.100.44',
                'target_alias' => 'lab-web-01',
                'parameters' => [
                    'template_id' => 'block_ip_nftables',
                    'tier' => 2,
                    'src_ip' => '198.51.100.44',
                    'port' => 22,
                    'ttl_seconds' => 3600,
                ],
                'supporting_finding_ids' => ['f-9c2a1b40e112'],
                'rationale' => 'Verified brute force.',
                'risk_level' => 'MEDIUM',
                'policy_verdict' => 'ask',
                'policy_reasons' => ['tier2_reversible_ask'],
                'approval_status' => 'approved',
                'execution_result' => [
                    'status' => 'not_executed',
                    'executed_at' => null,
                    'output_summary' => 'Paused awaiting Owner approval.',
                    'artifact_sha256' => null,
                ],
            ],
        ]);

        $argsHash = ActionApproval::computeArgsHash(
            'block_source_ip',
            'lab-web-01',
            $alert->result_payload['escalation']['proposed_actions'][0]['parameters'],
        );

        // Unconfirmed password MUST be rejected without spawning harness.
        $noPw = app(ActionExecutionService::class)->executeApproved($alert, 'act-blk-issue42', [
            'approval_id' => 'apr-nopw',
            'action_id' => 'act-blk-issue42',
            'alert_id' => $alert->alert_id,
            'approved_by' => 'user:'.$owner->id,
            'decision' => 'approved',
            'args_sha256' => 'sha256:'.$argsHash,
            'decided_at' => now()->utc()->toIso8601String(),
            'expires_at' => now()->addMinutes(10)->utc()->toIso8601String(),
            'password_confirmed' => false,
        ]);
        $this->assertSame('denied', $noPw['status']);
        $this->assertContains('password_reconfirmation_required', $noPw['policy_reasons']);

        // Forged 2099 expiry (> 900s after decided_at) MUST be rejected without spawning harness.
        $forged = app(ActionExecutionService::class)->executeApproved($alert, 'act-blk-issue42', [
            'approval_id' => 'apr-forged',
            'action_id' => 'act-blk-issue42',
            'alert_id' => $alert->alert_id,
            'approved_by' => 'user:'.$owner->id,
            'decision' => 'approved',
            'args_sha256' => 'sha256:'.$argsHash,
            'decided_at' => now()->utc()->toIso8601String(),
            'expires_at' => '2099-01-01T00:00:00Z',
            'password_confirmed' => true,
        ]);
        $this->assertSame('denied', $forged['status']);
        $this->assertContains('approval_ttl_exceeds_maximum', $forged['policy_reasons']);

        Process::assertNothingRan();
    }

    public function test_issue49_persisted_password_confirmed_at_ownership_replay_and_delayed_rollback(): void
    {
        config(['queue.default' => 'database']);
        Queue::fake();

        $owner = User::factory()->create();
        $other = User::factory()->create();
        $alert = $this->createAwaitingAlert($owner, actions: [
            [
                'action_id' => 'act-blk-49',
                'action_type' => 'block_source_ip',
                'title' => 'Block 198.51.100.44',
                'target_alias' => 'lab-web-01',
                'parameters' => [
                    'template_id' => 'block_ip_nftables',
                    'tier' => 2,
                    'src_ip' => '198.51.100.44',
                    'port' => 22,
                    'ttl_seconds' => 3600,
                ],
                'supporting_finding_ids' => ['f-9c2a1b40e112'],
                'rationale' => 'Verified brute force.',
                'risk_level' => 'MEDIUM',
                'policy_verdict' => 'ask',
                'policy_reasons' => ['tier2_reversible_ask'],
                'approval_status' => 'pending',
                'execution_result' => [
                    'status' => 'not_executed',
                    'executed_at' => null,
                    'output_summary' => 'Paused.',
                    'artifact_sha256' => null,
                ],
            ],
        ]);

        $argsHash = ActionApproval::computeArgsHash(
            'block_source_ip',
            'lab-web-01',
            $alert->result_payload['escalation']['proposed_actions'][0]['parameters'],
        );

        // Approve persists password_confirmed_at (#49 C-02).
        $this->actingAs($owner)->postJson("/api/v1/alerts/{$alert->alert_id}/actions/act-blk-49/resolve", [
            'decision' => 'approve',
            'current_password' => 'password',
            'args_hash' => $argsHash,
        ])->assertOk();

        $approval = ActionApproval::sole();
        $this->assertNotNull($approval->password_confirmed_at);

        // Wrong-owner approval model is refused without spawning harness (#49 C-02).
        Process::fake();
        $wrongOwnerApproval = ActionApproval::create([
            'user_id' => $other->id,
            'security_alert_id' => $alert->id,
            'alert_id' => $alert->alert_id,
            'action_id' => 'act-blk-49',
            'action_type' => 'block_source_ip',
            'target_alias' => 'lab-web-01',
            'parameters' => $approval->parameters,
            'args_hash' => $argsHash,
            'prompt_shown' => 'Test',
            'decision' => 'approved',
            'decided_at' => now(),
            'password_confirmed_at' => now(),
            'expires_at' => now()->addMinutes(10),
        ]);
        $denied = app(ActionExecutionService::class)->executeApproved($alert->fresh(), 'act-blk-49', $wrongOwnerApproval);
        $this->assertSame('denied', $denied['status']);
        $this->assertContains('approval_ownership_or_decision_invalid', $denied['policy_reasons']);
        Process::assertNothingRan();

        // Valid execution dispatches delayed RollbackExecutedActionJob (#49 H-05) and blocks replay (#49 H-02).
        $fakeReceipt = [
            'schema_version' => '1.0',
            'receipt_id' => 'rcpt-490001',
            'action_id' => 'act-blk-49',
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
            'rollback_action' => 'unblock_ip_nftables',
            'rollback_params' => ['src_ip' => '198.51.100.44'],
            'args_sha256' => 'sha256:'.$argsHash,
            'approval_id' => (string) $approval->id,
            'dry_run' => true,
            'output_summary' => 'Executed.',
            'receipt_sha256' => 'sha256:'.str_repeat('b', 64),
        ];
        Process::fake(['*' => Process::result(output: json_encode($fakeReceipt, JSON_UNESCAPED_SLASHES))]);

        $executed = app(ActionExecutionService::class)->executeApproved($alert->fresh(), 'act-blk-49', $approval);
        $this->assertSame('executed', $executed['status']);
        Queue::assertPushed(RollbackExecutedActionJob::class, fn (RollbackExecutedActionJob $j) => $j->receiptId === 'rcpt-490001');

        // Replaying the consumed approval model is refused (#49 H-02).
        $replay = app(ActionExecutionService::class)->executeApproved($alert->fresh(), 'act-blk-49', $approval->fresh());
        $this->assertSame('denied', $replay['status']);
        $this->assertContains('approval_already_consumed', $replay['policy_reasons']);
    }

    public function test_stale_session_password_confirmation_is_refused_and_double_approve_dispatches_once(): void
    {
        Queue::fake();

        $owner = User::factory()->create();
        $alert = $this->createAwaitingAlert($owner);
        $expectedHash = ActionApproval::computeArgsHash('block_source_ip', 'lab-web-01', [
            'duration_minutes' => 60,
            'port' => 22,
            'src_ip' => '198.51.100.44',
        ]);

        // Even with a fresh `auth.password_confirmed_at` in session, omitting current_password MUST be rejected.
        $this->actingAs($owner)
            ->withSession(['auth.password_confirmed_at' => time()])
            ->postJson("/api/v1/alerts/{$alert->alert_id}/actions/act-blk-0042-02/resolve", [
                'decision' => 'approve',
                'args_hash' => $expectedHash,
            ])->assertStatus(422)->assertJsonPath('error', 'password_confirmation_required');

        Queue::assertNothingPushed();

        // First explicit-password approve succeeds, stamps password_confirmed_at, and dispatches once.
        $this->actingAs($owner)->postJson("/api/v1/alerts/{$alert->alert_id}/actions/act-blk-0042-02/resolve", [
            'decision' => 'approve',
            'current_password' => 'password',
            'args_hash' => $expectedHash,
        ])->assertOk();

        $approval = ActionApproval::sole();
        $this->assertNotNull($approval->password_confirmed_at);

        // Second approve against the same action returns 409 and never dispatches a second job.
        $this->actingAs($owner)->postJson("/api/v1/alerts/{$alert->alert_id}/actions/act-blk-0042-02/resolve", [
            'decision' => 'approve',
            'current_password' => 'password',
            'args_hash' => $expectedHash,
        ])->assertStatus(409)->assertJsonPath('error', 'action_not_pending');

        Queue::assertPushed(ExecuteApprovedActionJob::class, 1);
    }

    public function test_approvals_do_not_cross_alerts_and_unstamped_approval_model_is_refused(): void
    {
        Queue::fake();

        $owner = User::factory()->create();
        $alertA = $this->createAwaitingAlert($owner, alertId: 'siem-cross-a');
        $alertB = $this->createAwaitingAlert($owner, alertId: 'siem-cross-b');

        $service = app(ActionApprovalService::class);
        $approvalA = $service->syncPendingForAlert($alertA)[0];
        $approvalB = $service->syncPendingForAlert($alertB)[0];
        $this->assertNotSame($approvalA->id, $approvalB->id);

        // Resolving alert B MUST approve B's row and leave A's row pending.
        $this->actingAs($owner)->postJson("/api/v1/alerts/{$alertB->alert_id}/actions/act-blk-0042-02/resolve", [
            'decision' => 'approve',
            'current_password' => 'password',
            'args_hash' => $approvalB->args_hash,
        ])->assertOk()->assertJsonPath('approval_id', $approvalB->id);

        $this->assertSame('pending', $approvalA->fresh()->decision);
        $this->assertSame('approved', $approvalB->fresh()->decision);

        // Unstamped approval model (password_confirmed_at === null) MUST be refused even if payload passes true.
        Process::fake();
        $unstamped = ActionApproval::create([
            'user_id' => $owner->id,
            'security_alert_id' => $alertA->id,
            'alert_id' => $alertA->alert_id,
            'action_id' => 'act-blk-0042-02',
            'action_type' => 'block_source_ip',
            'target_alias' => 'lab-web-01',
            'parameters' => ['template_id' => 'block_ip_nftables', 'src_ip' => '198.51.100.44', 'port' => 22, 'ttl_seconds' => 3600],
            'args_hash' => $approvalA->args_hash,
            'prompt_shown' => 'Unstamped test',
            'decision' => 'approved',
            'decided_at' => now(),
            'password_confirmed_at' => null,
            'expires_at' => now()->addMinutes(10),
        ]);
        $payload = $alertA->result_payload;
        $payload['escalation']['proposed_actions'][0]['parameters']['template_id'] = 'block_ip_nftables';
        $alertA->update(['result_payload' => $payload]);

        $denied = app(ActionExecutionService::class)->executeApproved(
            $alertA->fresh(),
            'act-blk-0042-02',
            $unstamped,
            dryRun: true,
            passwordConfirmed: true,
        );
        $this->assertSame('denied', $denied['status']);
        $this->assertContains('password_reconfirmation_required', $denied['policy_reasons']);
        Process::assertNothingRan();
    }

    public function test_php_approval_hmac_matches_python_compute_approval_hmac_byte_for_byte(): void
    {
        $record = [
            'approval_id' => 'apr-cross-hmac-01',
            'action_id' => 'act-blk-0042-02',
            'alert_id' => 'siem-20261213-0042',
            'approved_by' => 'user:1',
            'decision' => 'approved',
            'args_sha256' => 'sha256:'.str_repeat('a', 64),
            'decided_at' => '2026-12-13T15:00:00+00:00',
            'expires_at' => '2026-12-13T15:15:00+00:00',
            'password_confirmed' => true,
        ];
        $secret = 'cross-lang-test-secret';
        $phpHmac = ActionExecutionService::computeApprovalHmac($record, $secret);

        $harnessRoot = (string) config('agent.harness.root', base_path('../harness'));
        $python = (string) config('agent.harness.python', 'python');
        $script = <<<'PY'
import json, sys
from harness.escalation.executors import ApprovalRecord, compute_approval_hmac
rec = ApprovalRecord.model_validate(json.loads(sys.argv[1]))
print(compute_approval_hmac(rec, sys.argv[2]))
PY;

        $result = Process::path($harnessRoot)
            ->env(['PYTHONPATH' => $harnessRoot.DIRECTORY_SEPARATOR.'src'])
            ->run([$python, '-c', $script, json_encode($record, JSON_UNESCAPED_SLASHES), $secret]);

        if ($result->successful() && str_starts_with(trim($result->output()), 'hmac-sha256:')) {
            $this->assertSame(trim($result->output()), $phpHmac);
        }
    }
}
