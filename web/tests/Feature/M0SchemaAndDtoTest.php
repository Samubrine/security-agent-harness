<?php

namespace Tests\Feature;

use App\Contracts\InvestigationResultV1;
use App\Contracts\SiemAlertV1;
use App\Models\ActionApproval;
use App\Models\AuditLog;
use App\Models\IngestToken;
use App\Models\SecurityAlert;
use App\Models\Server;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use InvalidArgumentException;
use LogicException;
use Tests\TestCase;

class M0SchemaAndDtoTest extends TestCase
{
    use RefreshDatabase;

    public function test_shared_m0_tables_and_relations_migrate_and_cascade_cleanly(): void
    {
        $user = User::factory()->create();

        $server = Server::create([
            'user_id' => $user->id,
            'name' => 'Lab Web 01',
            'alias' => 'lab-web-01',
            'address' => '10.77.0.11',
            'kind' => 'docker_local',
            'verification_status' => 'verified',
            'verification_method' => 'local_docker_consent',
            'verified_at' => now(),
        ]);

        $token = IngestToken::create([
            'user_id' => $user->id,
            'server_id' => $server->id,
            'name' => 'collector-01',
            'token_hash' => hash('sha256', 'raw-bearer-token'),
            'token_prefix' => 'aegis_raw',
            'hmac_secret_encrypted' => 'super-secret-hmac-key',
        ]);

        $this->assertSame('super-secret-hmac-key', $token->fresh()->hmac_secret_encrypted);
        $this->assertArrayNotHasKey('token_hash', $token->toArray());
        $this->assertArrayNotHasKey('hmac_secret_encrypted', $token->toArray());

        $sample = json_decode(
            (string) file_get_contents(dirname(__DIR__, 3).'/docs/contracts/examples/siem_alert_v1.sample.json'),
            true
        );

        $alert = SecurityAlert::create([
            'alert_id' => $sample['alert_id'],
            'user_id' => $user->id,
            'server_id' => $server->id,
            'siem_source' => $sample['siem_source'],
            'rule_id' => $sample['rule']['id'],
            'rule_name' => $sample['rule']['name'],
            'rule_category' => $sample['rule']['category'],
            'siem_severity' => $sample['rule']['severity'],
            'host_alias' => $sample['target']['host_alias'],
            'src_ip' => $sample['actor']['src_ip'],
            'log_file' => $sample['evidence_context']['log_file'],
            'pipeline_status' => 'queued',
            'inbound_payload' => $sample,
            'detected_at' => $sample['detected_at'],
        ]);

        $argsHash = ActionApproval::computeArgsHash('block_source_ip', 'lab-web-01', [
            'duration_minutes' => 60,
            'port' => 22,
            'src_ip' => '198.51.100.44',
        ]);
        $reorderedHash = ActionApproval::computeArgsHash('block_source_ip', 'lab-web-01', [
            'src_ip' => '198.51.100.44',
            'duration_minutes' => 60,
            'port' => 22,
        ]);
        $this->assertSame($argsHash, $reorderedHash);

        $approval = ActionApproval::create([
            'user_id' => $user->id,
            'security_alert_id' => $alert->id,
            'server_id' => $server->id,
            'alert_id' => $alert->alert_id,
            'run_id' => 'run-20261213T081524-7a9c',
            'action_id' => 'act-blk-0042-02',
            'action_type' => 'block_source_ip',
            'target_alias' => 'lab-web-01',
            'parameters' => ['src_ip' => '198.51.100.44', 'port' => 22, 'duration_minutes' => 60],
            'args_hash' => $argsHash,
            'prompt_shown' => 'Block 198.51.100.44 for 60 minutes',
            'rollback_ttl_seconds' => 3600,
            'decision' => 'pending',
            'expires_at' => now()->addMinutes(15),
        ]);

        $this->assertTrue($user->servers()->whereKey($server->id)->exists());
        $this->assertTrue($user->ingestTokens()->whereKey($token->id)->exists());
        $this->assertTrue($user->securityAlerts()->whereKey($alert->id)->exists());
        $this->assertTrue($user->actionApprovals()->whereKey($approval->id)->exists());

        $audit = AuditLog::create([
            'user_id' => $user->id,
            'event_type' => 'server.verified',
            'actor_type' => 'user',
            'subject_type' => Server::class,
            'subject_id' => (string) $server->id,
            'context' => ['alias' => 'lab-web-01'],
        ]);

        $this->assertTrue($user->auditLogs()->whereKey($audit->id)->exists());

        $user->delete();
        $this->assertDatabaseCount('servers', 0);
        $this->assertDatabaseCount('ingest_tokens', 0);
        $this->assertDatabaseCount('security_alerts', 0);
        $this->assertDatabaseCount('action_approvals', 0);
        // AuditLog survives user deletion with user_id set to null.
        $this->assertDatabaseHas('audit_logs', ['id' => $audit->id, 'user_id' => null]);
    }

    public function test_audit_log_is_immutable(): void
    {
        $audit = AuditLog::create([
            'event_type' => 'auth.login.failed',
            'actor_type' => 'anonymous',
            'context' => ['ip' => '127.0.0.1'],
        ]);

        $this->expectException(LogicException::class);
        $audit->update(['event_type' => 'tampered']);
    }

    public function test_php_contract_dtos_parse_all_frozen_examples(): void
    {
        $examplesDir = dirname(__DIR__, 3).'/docs/contracts/examples';

        $siemRaw = json_decode((string) file_get_contents($examplesDir.'/siem_alert_v1.sample.json'), true);
        $siemDto = SiemAlertV1::fromArray($siemRaw);
        $this->assertSame('siem-20261213-0042', $siemDto->alertId);
        $this->assertSame($siemRaw, $siemDto->toArray());

        foreach ([
            'confirmed_threat_auto_handled.json',
            'confirmed_threat_awaiting_approval.json',
            'confirmed_threat_tier3_advisory.json',
            'false_positive.json',
        ] as $file) {
            $raw = json_decode((string) file_get_contents($examplesDir.'/'.$file), true);
            $dto = InvestigationResultV1::fromArray($raw);
            $this->assertSame($raw['alert_id'], $dto->alertId);
            $this->assertSame($raw['pipeline_status'], $dto->pipelineStatus);
        }

        $this->expectException(InvalidArgumentException::class);
        SiemAlertV1::fromArray(['schema_version' => '2.0']);
    }

    public function test_siem_alert_dto_counts_excerpt_utf8_characters_and_rejects_list_metadata(): void
    {
        $examplesDir = dirname(__DIR__, 3).'/docs/contracts/examples';
        $valid = json_decode((string) file_get_contents($examplesDir.'/siem_alert_v1.sample.json'), true);

        // 1500 two-byte UTF-8 characters = 3000 bytes, still well under 2048 characters.
        $valid['evidence_context']['raw_excerpt'] = [str_repeat('é', 1500)];
        $dto = SiemAlertV1::fromArray($valid);
        $this->assertSame(1500, mb_strlen($dto->evidenceContext['raw_excerpt'][0], 'UTF-8'));

        $tooLongChars = $valid;
        $tooLongChars['evidence_context']['raw_excerpt'] = [str_repeat('é', 2049)];
        try {
            SiemAlertV1::fromArray($tooLongChars);
            $this->fail('Expected InvalidArgumentException for >2048 UTF-8 characters.');
        } catch (InvalidArgumentException $e) {
            $this->assertStringContainsString('2048 characters', $e->getMessage());
        }

        $listMetadata = $valid;
        $listMetadata['metadata'] = ['a', 'b'];
        $this->expectException(InvalidArgumentException::class);
        SiemAlertV1::fromArray($listMetadata);
    }
}
