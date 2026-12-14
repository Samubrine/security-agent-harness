<?php

namespace Tests\Feature\Api;

use App\Jobs\ProcessSecurityAlertJob;
use App\Models\AuditLog;
use App\Models\IngestToken;
use App\Models\SecurityAlert;
use App\Models\Server;
use App\Models\User;
use App\Security\IngestRequestVerifier;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Queue;
use Tests\TestCase;

/**
 * The Layer 1 -> Laravel ingest boundary (ING-01..07, T-05..T-07 in auth-and-ai-governance.md).
 *
 * Requests are sent with call() and an explicit raw body, because the HMAC covers the exact bytes.
 */
class IngestAuthenticationTest extends TestCase
{
    use RefreshDatabase;

    private const URI = '/api/v1/alerts/ingest';

    protected function setUp(): void
    {
        parent::setUp();
        Queue::fake();
    }

    private function server(string $alias = 'lab-web-01', ?User $owner = null): Server
    {
        return Server::create([
            'user_id' => ($owner ?? User::factory()->create())->id,
            'name' => $alias,
            'alias' => $alias,
            'address' => '10.77.0.11',
        ]);
    }

    /** @return array<string, mixed> */
    private function alert(string $hostAlias = 'lab-web-01', string $alertId = 'siem-20261213-0042'): array
    {
        return [
            'schema_version' => '1.0',
            'alert_id' => $alertId,
            'detected_at' => '2026-12-13T08:15:22Z',
            'siem_source' => 'aegis-siem',
            'rule' => ['id' => 'SIEM-SSH-001', 'name' => 'Repeated SSH failures', 'category' => 'authentication', 'severity' => 'high'],
            'target' => ['host_alias' => $hostAlias],
            'evidence_context' => ['log_file' => 'auth.log', 'raw_excerpt' => ['sshd: Failed password for root from 198.51.100.44']],
        ];
    }

    /**
     * Sign like harness/src/harness/siem/ingest.py: compact JSON, sorted keys, exact bytes.
     *
     * @param  array<string, mixed>  $payload
     */
    private function send(array $payload, string $token, string $secret, ?int $timestamp = null, ?string $rawBody = null, ?string $signature = null)
    {
        $rawBody ??= json_encode($this->sortKeys($payload), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $timestamp ??= time();

        return $this->call('POST', self::URI, [], [], [], [
            'HTTP_AUTHORIZATION' => 'Bearer '.$token,
            'HTTP_X_AEGIS_TIMESTAMP' => (string) $timestamp,
            'HTTP_X_AEGIS_SIGNATURE' => $signature ?? IngestRequestVerifier::sign($rawBody, $secret, $timestamp),
            'CONTENT_TYPE' => 'application/json',
            'HTTP_ACCEPT' => 'application/json',
        ], $rawBody);
    }

    /** @param array<string, mixed> $value */
    private function sortKeys(array $value): array
    {
        ksort($value);

        return array_map(fn ($v) => is_array($v) && ! array_is_list($v) ? $this->sortKeys($v) : $v, $value);
    }

    public function test_a_correctly_signed_alert_is_accepted_and_owned_by_the_tokens_account(): void
    {
        $server = $this->server();
        [$model, $token, $secret] = IngestToken::issue($server);

        $this->send($this->alert(), $token, $secret)->assertStatus(202);

        $alert = SecurityAlert::sole();
        $this->assertSame($server->user_id, $alert->user_id);
        $this->assertSame($server->id, $alert->server_id);
        $this->assertSame('authentication', $alert->rule_category);
        $this->assertNotNull($model->fresh()->last_used_at);
        Queue::assertPushed(ProcessSecurityAlertJob::class, 1);
    }

    public function test_the_signature_matches_the_python_reference_signer(): void
    {
        // Vectors produced by harness.siem.ingest.sign (Layer 1, PR #18) with secret="s3cret",
        // timestamp=1765613722; the second body carries non-ASCII UTF-8 bytes.
        $this->assertSame(
            'v1=1709c34265bb3e20eb41f45af4cd6c10da0fc486b8231d6261abd9176e745d47',
            IngestRequestVerifier::sign('{"a":1}', 's3cret', 1765613722),
        );
        $this->assertSame(
            'v1=b5bf4eac29e1469215d05a3efb673a78f935f5c889eb4d88a8f77ca5f0a1f467',
            IngestRequestVerifier::sign('{"alert_id":"x","é":1}', 's3cret', 1765613722),
        );
    }

    public function test_tokens_are_stored_as_hashes_and_secrets_encrypted(): void
    {
        [$model, $token, $secret] = IngestToken::issue($this->server());

        $row = (array) \DB::table('ingest_tokens')->where('id', $model->id)->first();
        $this->assertSame(hash('sha256', $token), $row['token_hash']);
        $this->assertStringNotContainsString($token, json_encode($row));
        $this->assertStringNotContainsString($secret, json_encode($row));
        $this->assertSame($secret, $model->fresh()->hmac_secret_encrypted);
    }

    public function test_requests_without_valid_credentials_are_rejected_with_401(): void
    {
        $server = $this->server();
        [$model, $token, $secret] = IngestToken::issue($server);
        $payload = $this->alert();

        // T-05: no token, unknown token, wrong secret, tampered body, stale or missing timestamp, revoked token.
        $this->call('POST', self::URI, [], [], [], ['CONTENT_TYPE' => 'application/json', 'HTTP_ACCEPT' => 'application/json'], json_encode($payload))
            ->assertStatus(401);
        $this->send($payload, 'aegis_it_unknown', $secret)->assertStatus(401);
        $this->send($payload, $token, 'not-the-secret')->assertStatus(401);

        $signedBody = json_encode($payload);
        $tamperedBody = str_replace('"high"', '"low"', $signedBody);
        $ts = time();
        $this->send($payload, $token, $secret, $ts, $tamperedBody, IngestRequestVerifier::sign($signedBody, $secret, $ts))
            ->assertStatus(401);

        $this->send($payload, $token, $secret, time() - 301)->assertStatus(401);
        $this->send($payload, $token, $secret, time() + 301)->assertStatus(401);

        $model->revoke();
        $this->send($payload, $token, $secret)->assertStatus(401);

        $this->assertSame(0, SecurityAlert::count());
        Queue::assertNothingPushed();
    }

    public function test_a_timestamp_inside_the_window_is_accepted(): void
    {
        [, $token, $secret] = IngestToken::issue($this->server());

        $this->send($this->alert(), $token, $secret, time() - 290)->assertStatus(202);
    }

    public function test_a_token_cannot_send_alerts_for_another_server(): void
    {
        $owner = User::factory()->create();
        $mine = $this->server('server-lab', $owner);
        $this->server('server-web', $owner);
        $someoneElses = $this->server('lab-web-01');
        [, $token, $secret] = IngestToken::issue($mine);

        // T-07 / ING-02: another server of the same account, and another account's alias.
        $this->send($this->alert('server-web'), $token, $secret)->assertStatus(403);
        $this->send($this->alert($someoneElses->alias), $token, $secret)->assertStatus(403);

        $this->assertSame(0, SecurityAlert::count());
    }

    public function test_alert_ids_are_idempotent_per_server_not_globally(): void
    {
        [, $tokenA, $secretA] = IngestToken::issue($this->server('lab-web-01'));
        [, $tokenB, $secretB] = IngestToken::issue($this->server('lab-web-01'));

        // T-06: a repeat from the same server is a duplicate ...
        $this->send($this->alert(), $tokenA, $secretA)->assertStatus(202);
        $this->send($this->alert(), $tokenA, $secretA)->assertStatus(200)->assertJsonPath('duplicate', true);

        // ... but another account cannot pre-claim (or suppress) that alert_id.
        $this->send($this->alert(), $tokenB, $secretB)->assertStatus(202);

        $this->assertSame(2, SecurityAlert::count());
        Queue::assertPushed(ProcessSecurityAlertJob::class, 2);
    }

    public function test_an_oversized_body_is_rejected_with_413(): void
    {
        config(['agent.ingest.max_body_bytes' => 512]);
        [, $token, $secret] = IngestToken::issue($this->server());
        $payload = $this->alert();
        $payload['metadata'] = ['padding' => str_repeat('x', 600)];

        $this->send($payload, $token, $secret)->assertStatus(413);
    }

    public function test_an_invalid_payload_is_rejected_with_422(): void
    {
        [, $token, $secret] = IngestToken::issue($this->server());
        $payload = $this->alert();
        unset($payload['rule']);

        $this->send($payload, $token, $secret)->assertStatus(422);
    }

    public function test_unknown_fields_and_non_rfc3339_timestamps_are_rejected_with_422(): void
    {
        [, $token, $secret] = IngestToken::issue($this->server());

        $withExtraRoot = $this->alert();
        $withExtraRoot['unexpected'] = 'nope';
        $this->send($withExtraRoot, $token, $secret)->assertStatus(422)->assertJsonValidationErrors('unexpected');

        $withExtraNested = $this->alert();
        $withExtraNested['target']['extra'] = 'nope';
        $this->send($withExtraNested, $token, $secret)->assertStatus(422)->assertJsonValidationErrors('target.extra');

        $withLooseDate = $this->alert();
        $withLooseDate['detected_at'] = '2026-12-13 08:15:22';
        $this->send($withLooseDate, $token, $secret)->assertStatus(422)->assertJsonValidationErrors('detected_at');

        $withListMetadata = $this->alert();
        $withListMetadata['metadata'] = ['not', 'an-object'];
        $this->send($withListMetadata, $token, $secret)->assertStatus(422);
    }

    public function test_multibyte_excerpt_under_2048_characters_is_accepted(): void
    {
        [, $token, $secret] = IngestToken::issue($this->server());
        $payload = $this->alert();
        $payload['evidence_context']['raw_excerpt'] = [str_repeat('é', 1500)];

        $this->send($payload, $token, $secret)->assertStatus(202);
    }

    public function test_ingest_is_rate_limited_per_token(): void
    {
        config(['agent.ingest.per_token_per_minute' => 2]);
        [, $token, $secret] = IngestToken::issue($this->server());

        $this->send($this->alert(alertId: 'siem-rate-0001'), $token, $secret)->assertStatus(202);
        $this->send($this->alert(alertId: 'siem-rate-0002'), $token, $secret)->assertStatus(202);
        $this->send($this->alert(alertId: 'siem-rate-0003'), $token, $secret)->assertStatus(429);
    }

    public function test_unauthenticated_requests_return_401_past_the_per_token_limit(): void
    {
        config([
            'agent.ingest.per_token_per_minute' => 2,
            'agent.ingest.per_ip_per_minute' => 10,
        ]);
        $rawBody = json_encode($this->alert());

        for ($i = 0; $i < 4; $i++) {
            $this->call('POST', self::URI, [], [], [], [
                'CONTENT_TYPE' => 'application/json',
                'HTTP_ACCEPT' => 'application/json',
            ], $rawBody)->assertStatus(401);
        }
    }

    public function test_rejections_are_audited_without_secrets(): void
    {
        [, $token, $secret] = IngestToken::issue($this->server());

        $this->send($this->alert(), $token, 'wrong-secret')->assertStatus(401);

        $log = AuditLog::where('event_type', 'ingest.rejected')->sole();
        $this->assertSame('bad_signature', $log->context['reason']);
        $this->assertStringNotContainsString($token, json_encode($log->toArray()));
        $this->assertStringNotContainsString($secret, json_encode($log->toArray()));
    }

    public function test_the_artisan_commands_register_a_server_and_issue_and_revoke_a_token(): void
    {
        $this->withoutMockingConsoleOutput();
        $user = User::factory()->create(['email' => 'owner@example.com']);

        $this->assertSame(0, Artisan::call('aegis:server-register', ['email' => 'owner@example.com', 'alias' => 'lab-web-01', 'address' => '10.77.0.11']));
        $server = Server::whereBelongsTo($user)->sole();
        $this->assertSame('unverified', $server->verification_status);

        $this->assertSame(0, Artisan::call('aegis:ingest-token', ['email' => 'owner@example.com', 'alias' => 'lab-web-01']));
        $output = Artisan::output();
        $this->assertMatchesRegularExpression('/AEGIS_INGEST_TOKEN=(\S+)/', $output);
        preg_match('/AEGIS_INGEST_TOKEN=(\S+)/', $output, $t);
        preg_match('/AEGIS_INGEST_SECRET=(\S+)/', $output, $s);
        $this->send($this->alert(), $t[1], $s[1])->assertStatus(202);

        $this->assertSame(0, Artisan::call('aegis:ingest-token-revoke', ['id' => IngestToken::sole()->id]));
        $this->send($this->alert(alertId: 'siem-after-revoke'), $t[1], $s[1])->assertStatus(401);

        $this->assertSame(
            // The revoked-token 401 is an anonymous caller: logged, never written to audit_logs.
            ['server.registered', 'ingest_token.issued', 'ingest_token.revoked'],
            AuditLog::orderBy('id')->pluck('event_type')->all(),
        );
    }
}
