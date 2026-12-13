<?php

namespace Tests\Feature\Api;

use App\Jobs\ExecuteApprovedActionJob;
use App\Models\ActionApproval;
use App\Models\SecurityAlert;
use App\Models\Server;
use App\Models\User;
use App\Security\ActionApprovalService;
use Illuminate\Foundation\Testing\RefreshDatabase;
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

        // AUTHN-07: missing or wrong password is rejected.
        $this->actingAs($owner)->postJson("/api/v1/alerts/{$alert->alert_id}/actions/act-blk-0042-02/resolve", [
            'decision' => 'approve',
        ])->assertStatus(422)->assertJsonPath('error', 'password_confirmation_required');

        Queue::assertNothingPushed();

        $expectedHash = ActionApproval::computeArgsHash('block_source_ip', 'lab-web-01', [
            'duration_minutes' => 60,
            'port' => 22,
            'src_ip' => '198.51.100.44',
        ]);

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

        // Tampered parameters submitted at resolve time -> rejected with args_hash_mismatch.
        $this->actingAs($owner)->postJson("/api/v1/alerts/{$alert->alert_id}/actions/act-blk-0042-02/resolve", [
            'decision' => 'approve',
            'current_password' => 'password',
            'parameters' => [
                'src_ip' => '198.51.100.99', // changed IP!
                'port' => 22,
                'duration_minutes' => 60,
            ],
        ])->assertStatus(422)->assertJsonPath('error', 'args_hash_mismatch');

        // Expired after 15 minutes -> rejected with approval_expired.
        $approval = ActionApproval::sole();
        $approval->forceFill(['expires_at' => now()->subMinute()])->save();

        $this->actingAs($owner)->postJson("/api/v1/alerts/{$alert->alert_id}/actions/act-blk-0042-02/resolve", [
            'decision' => 'approve',
            'current_password' => 'password',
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

        $this->actingAs($owner)->postJson("/api/v1/alerts/{$loopbackAlert->alert_id}/actions/act-blk-loopback/resolve", [
            'decision' => 'approve',
            'current_password' => 'password',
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
}
