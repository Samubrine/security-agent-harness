<?php

namespace Tests\Feature;

use App\Agent\Harness\HarnessException;
use App\Agent\Harness\HarnessRunner;
use App\Agent\Harness\RunOwnership;
use App\Agent\Tools\RunInvestigationTool;
use App\Agent\Tools\ToolException;
use App\Models\Server;
use App\Models\User;
use App\Security\Ed25519ScopeSigner;
use App\Security\ScopeMinter;
use App\Security\ServerOwnershipVerifier;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Process;
use InvalidArgumentException;
use RuntimeException;
use Tests\TestCase;

/**
 * Ownership verification and auto Ed25519 scope minting (Issue #10, OWN-01..06, T-10).
 */
class ServerOwnershipAndScopeTest extends TestCase
{
    use RefreshDatabase;

    private string $keyDir;

    private string $scopesDir;

    private string $logsDir;

    private string $privateKey;

    private string $publicKey;

    protected function setUp(): void
    {
        parent::setUp();

        $base = sys_get_temp_dir().DIRECTORY_SEPARATOR.'aegis-own-test-'.uniqid();
        $this->keyDir = $base.DIRECTORY_SEPARATOR.'keys';
        $this->scopesDir = $base.DIRECTORY_SEPARATOR.'scopes';
        $this->logsDir = $base.DIRECTORY_SEPARATOR.'logs';
        File::ensureDirectoryExists($this->logsDir);
        $this->privateKey = $this->keyDir.DIRECTORY_SEPARATOR.'scope_ed25519_private.pem';
        $this->publicKey = $this->keyDir.DIRECTORY_SEPARATOR.'scope_ed25519_public.pem';

        config([
            'agent.harness.private_key' => $this->privateKey,
            'agent.harness.public_key' => $this->publicKey,
            'agent.harness.user_scopes_dir' => $this->scopesDir,
            'agent.harness.allow_shared_lab_scope_fallback' => false,
            'agent.ownership.allowed_log_roots' => [$this->logsDir],
        ]);

        app(Ed25519ScopeSigner::class)->generateKeypair($this->privateKey, $this->publicKey);
    }

    protected function tearDown(): void
    {
        File::deleteDirectory(dirname($this->keyDir));
        parent::tearDown();
    }

    public function test_external_server_verification_over_https_mints_valid_ed25519_scope(): void
    {
        $user = User::factory()->create();
        $server = Server::create([
            'user_id' => $user->id,
            'name' => 'Prod Web',
            'alias' => 'prod-web-01',
            'address' => '203.0.113.10',
            'kind' => 'external',
            'metadata' => ['ports' => [80, 443]],
        ]);

        $verifier = app(ServerOwnershipVerifier::class);
        $token = $verifier->issueChallenge($server);

        // OWN-01: >= 128 bits random token, 24h expiry.
        $this->assertGreaterThanOrEqual(32, strlen($token));
        $this->assertNotNull($server->fresh()->verification_token_expires_at);

        Http::fake([
            'https://203.0.113.10/.well-known/aegis-verify.txt' => Http::response($token."\n", 200),
        ]);

        $this->assertTrue($verifier->verifyExternal($server));

        $server->refresh();
        $this->assertSame('verified', $server->verification_status);
        $this->assertSame('https_well_known', $server->verification_method);
        $this->assertNotNull($server->verified_at);
        $this->assertNotNull($server->reverify_due_at);
        $this->assertNotNull($server->scope_ref);
        $this->assertFileExists($server->scope_ref);

        $signed = json_decode((string) file_get_contents($server->scope_ref), true);
        $this->assertSame('net:203.0.113.10', $signed['aliases']['prod-web-01']);
        $this->assertSame([80, 443], $signed['networks'][0]['ports']);

        $signer = app(Ed25519ScopeSigner::class);
        $this->assertTrue($signer->verifyScope($signed, $this->publicKey));

        // Tampering with any signed field must invalidate the Ed25519 signature.
        $tampered = $signed;
        $tampered['aliases']['prod-web-01'] = 'net:10.77.0.99';
        $this->assertFalse($signer->verifyScope($tampered, $this->publicKey));

        // Cross-language check: if the Python harness venv is installed, verify with harness.policy.scope.
        $python = (string) config('agent.harness.python');
        if (is_file($python)) {
            $check = Process::path(self::harnessPath())->env([
                'PYTHONPATH' => self::harnessPath('src'),
            ])->run([
                $python, '-c',
                'from pathlib import Path; from harness.policy.scope import load_scope; from harness.policy.grants import mint_from_scope; '
                .'s = load_scope(Path('.json_encode($server->scope_ref).'), public_key_path=Path('.json_encode($this->publicKey).')); '
                .'g = mint_from_scope(s, run_id="run-test"); assert "prod-web-01" in [x.alias for x in g.grants]',
            ]);
            $this->assertTrue($check->successful(), 'Python harness rejected Laravel-minted scope: '.$check->errorOutput());
        }
    }

    public function test_local_docker_containers_verify_and_public_addresses_are_refused(): void
    {
        $user = User::factory()->create();
        $dvwa = Server::create([
            'user_id' => $user->id,
            'name' => 'DVWA',
            'alias' => 'dvwa',
            'address' => '10.77.0.13',
            'kind' => 'docker_local',
        ]);
        $juice = Server::create([
            'user_id' => $user->id,
            'name' => 'Juice Shop',
            'alias' => 'juice-shop',
            'address' => '10.77.0.14',
            'kind' => 'docker_local',
        ]);

        $verifier = app(ServerOwnershipVerifier::class);

        // Without Owner password consent, local_docker_consent fails.
        $this->assertFalse($verifier->verifyLocalDocker($dvwa, ownerConfirmedPassword: false));
        $this->assertSame('unverified', $dvwa->fresh()->verification_status);

        // With Owner password consent (OWN-06), DVWA verifies and mints Ed25519 scope.
        $this->assertTrue($verifier->verifyLocalDocker($dvwa, ownerConfirmedPassword: true));
        $this->assertSame('verified', $dvwa->fresh()->verification_status);
        $this->assertSame('local_docker_consent', $dvwa->fresh()->verification_method);

        // Local HTTP challenge path (OWN-06) verifies Juice Shop without public HTTPS.
        $token = $verifier->issueChallenge($juice);
        Http::fake([
            'http://10.77.0.14/.well-known/aegis-verify.txt' => Http::response($token, 200),
        ]);
        $this->assertTrue($verifier->verifyLocalDocker($juice, ownerConfirmedPassword: false, useHttpChallenge: true));
        $this->assertSame('local_http_challenge', $juice->fresh()->verification_method);

        $signed = json_decode((string) file_get_contents((string) $juice->fresh()->scope_ref), true);
        $this->assertSame('net:10.77.0.13', $signed['aliases']['dvwa']);
        $this->assertSame('net:10.77.0.14', $signed['aliases']['juice-shop']);
        $this->assertTrue(app(Ed25519ScopeSigner::class)->verifyScope($signed, $this->publicKey));

        // Public IP or domain MUST NOT bypass HTTPS via the docker_local path.
        $publicHost = Server::create([
            'user_id' => $user->id,
            'name' => 'External Pretending Local',
            'alias' => 'public-box',
            'address' => '8.8.8.8',
            'kind' => 'docker_local',
        ]);

        $this->expectException(InvalidArgumentException::class);
        $verifier->verifyLocalDocker($publicHost, ownerConfirmedPassword: true);
    }

    public function test_unverified_server_is_excluded_from_active_scope_and_refuses_active_scans(): void
    {
        $user = User::factory()->create();
        $allowedServerLogs = $this->logsDir.DIRECTORY_SEPARATOR."user-{$user->id}".DIRECTORY_SEPARATOR.'unverified-box';
        File::ensureDirectoryExists($allowedServerLogs);

        Server::create([
            'user_id' => $user->id,
            'name' => 'Unverified Server',
            'alias' => 'unverified-box',
            'address' => '10.77.0.55',
            'kind' => 'docker_local',
            'verification_status' => 'unverified',
            'metadata' => ['log_path' => $allowedServerLogs, 'log_alias' => 'unverified-logs'],
        ]);

        // Unverified server attempting arbitrary filesystem path outside allowed_log_roots MUST be excluded.
        Server::create([
            'user_id' => $user->id,
            'name' => 'Escape Attempt',
            'alias' => 'escape-box',
            'address' => '10.77.0.56',
            'kind' => 'docker_local',
            'verification_status' => 'unverified',
            'metadata' => ['log_path' => $this->keyDir, 'log_alias' => 'escape-logs'],
        ]);

        // OWN-04 / T-10: minted scope omits net: alias for unverified server and blocks disallowed log paths.
        $scopePath = app(ScopeMinter::class)->mintForUser($user);
        $signed = json_decode((string) file_get_contents($scopePath), true);
        $this->assertArrayNotHasKey('unverified-box', $signed['aliases']);
        $this->assertArrayNotHasKey('escape-logs', $signed['aliases']);
        $this->assertSame('fs:'.realpath($allowedServerLogs), $signed['aliases']['unverified-logs']);
        $this->assertSame([], $signed['networks']);

        // Active port_scan against unverified target is refused before any tool/process runs.
        Process::fake();
        try {
            app(RunOwnership::class)->actingFor($user->id, function () {
                app(RunInvestigationTool::class)->execute([
                    'skill' => 'port_scan',
                    'target' => 'unverified-box',
                    'objective' => 'Scan unverified target',
                ]);
            });
            $this->fail('Expected ToolException when scanning an unverified server.');
        } catch (ToolException $e) {
            $this->assertStringContainsString('unverified', $e->getMessage());
            $this->assertStringContainsString('OWN-04', $e->getMessage());
        }
        Process::assertNothingRan();
    }

    public function test_failed_reverification_removes_external_server_from_active_scope(): void
    {
        $user = User::factory()->create();
        $server = Server::create([
            'user_id' => $user->id,
            'name' => 'Expiring Host',
            'alias' => 'expiring-host',
            'address' => '203.0.113.20',
            'kind' => 'external',
            'verification_status' => 'verified',
            'verification_method' => 'https_well_known',
            'verification_token' => 'aegis-verify-'.str_repeat('a', 32),
            'verification_token_expires_at' => now()->addHours(12),
            'verified_at' => now()->subDays(31),
            'reverify_due_at' => now()->subDay(),
        ]);

        Http::fake([
            'https://203.0.113.20/.well-known/aegis-verify.txt' => Http::response('Not Found', 404),
        ]);

        $checked = app(ServerOwnershipVerifier::class)->reverifyDueServers();
        $this->assertSame(1, $checked);

        $server->refresh();
        $this->assertSame('expired', $server->verification_status);
        $this->assertNull($server->scope_ref);

        $scopePath = app(ScopeMinter::class)->scopePathForUser($user);
        $signed = json_decode((string) file_get_contents($scopePath), true);
        $this->assertArrayNotHasKey('expiring-host', $signed['aliases']);
    }

    public function test_private_key_inside_web_root_is_refused(): void
    {
        $this->expectException(RuntimeException::class);
        app(Ed25519ScopeSigner::class)->assertPrivateKeyOutsideWebRoot(public_path('scope_private.pem'));
    }

    public function test_server_api_enforces_password_confirmation_and_cross_account_404(): void
    {
        $owner = User::factory()->create();
        $other = User::factory()->create();

        // AUTHN-07: wrong password fails registration.
        $this->actingAs($owner)->postJson('/api/v1/servers', [
            'name' => 'DVWA',
            'alias' => 'dvwa',
            'address' => '10.77.0.13',
            'kind' => 'docker_local',
            'current_password' => 'wrong-password',
        ])->assertStatus(422);

        $created = $this->actingAs($owner)->postJson('/api/v1/servers', [
            'name' => 'DVWA',
            'alias' => 'dvwa',
            'address' => '10.77.0.13',
            'kind' => 'docker_local',
            'current_password' => 'password',
        ])->assertStatus(201);

        $serverId = $created->json('id');

        // AUTHZ-04: another user cannot verify or see the Owner's server.
        $this->actingAs($other)->postJson("/api/v1/servers/{$serverId}/verify", [
            'current_password' => 'password',
        ])->assertNotFound();

        $this->actingAs($other)->getJson('/api/v1/servers')
            ->assertOk()
            ->assertJsonCount(0, 'data');

        // Owner verifies with password confirmation -> Ed25519 scope auto-minted.
        $this->actingAs($owner)->postJson("/api/v1/servers/{$serverId}/verify", [
            'current_password' => 'password',
        ])->assertOk()
            ->assertJsonPath('verification_status', 'verified')
            ->assertJsonPath('scope_minted', true);
    }

    public function test_verified_ip_binding_ignores_user_supplied_ip_and_blocks_dns_rebinding_and_ssrf(): void
    {
        $owner = User::factory()->create();
        $verifier = app(ServerOwnershipVerifier::class);

        // 1. User-supplied metadata.ip is ignored; docker_local with hostname resolving to 8.8.8.8 is refused.
        $spoofLocal = Server::create([
            'user_id' => $owner->id,
            'name' => 'Spoof Local',
            'alias' => 'dvwa-spoof',
            'address' => 'dvwa',
            'kind' => 'docker_local',
            'metadata' => ['ip' => '8.8.8.8'],
        ]);
        $verifier->setDnsResolver(fn (string $host) => $host === 'dvwa' ? '8.8.8.8' : null);
        try {
            $verifier->verifyLocalDocker($spoofLocal, ownerConfirmedPassword: true);
            $this->fail('Expected docker_local resolving to public IP 8.8.8.8 to be refused.');
        } catch (InvalidArgumentException) {
            $this->assertSame('unverified', $spoofLocal->fresh()->verification_status);
        }

        // 2. External hostname resolving to 198.51.100.55 ignores spoofed metadata.ip=203.0.113.99 and signs 198.51.100.55.
        $ext = Server::create([
            'user_id' => $owner->id,
            'name' => 'External Host',
            'alias' => 'ext-host',
            'address' => 'app.example.com',
            'kind' => 'external',
            'metadata' => ['ip' => '203.0.113.99'],
        ]);
        $token = $verifier->issueChallenge($ext);
        $verifier->setDnsResolver(fn (string $host) => $host === 'app.example.com' ? '198.51.100.55' : null);
        Http::fake([
            'https://app.example.com/.well-known/aegis-verify.txt' => Http::response($token, 200),
        ]);

        $this->assertTrue($verifier->verifyExternal($ext));
        $ext->refresh();
        $this->assertNull($ext->verification_token, 'Plaintext challenge token must be cleared after success.');
        $this->assertSame('198.51.100.55', $ext->metadata['verified_ip']);
        $this->assertArrayNotHasKey('ip', $ext->metadata);

        $signed = json_decode((string) file_get_contents((string) $ext->scope_ref), true);
        $this->assertSame('net:198.51.100.55', $signed['aliases']['ext-host']);

        // 3. External hostname rebinding to cloud metadata IP 169.254.169.254 is refused.
        $rebind = Server::create([
            'user_id' => $owner->id,
            'name' => 'Rebind Host',
            'alias' => 'rebind-host',
            'address' => 'rebind.example.com',
            'kind' => 'external',
        ]);
        $verifier->issueChallenge($rebind);
        $verifier->setDnsResolver(fn () => '169.254.169.254');
        $this->assertFalse($verifier->verifyExternal($rebind));

        // 4. SSRF & all-digit alias & disallowed log_path are rejected at registration API.
        foreach (['169.254.169.254', '0.0.0.0', '100.64.0.1', 'fe80::1', 'fc00::1', '[::1]'] as $badExt) {
            $this->actingAs($owner)->postJson('/api/v1/servers', [
                'name' => 'Bad External',
                'alias' => 'bad-ext-'.substr(md5($badExt), 0, 6),
                'address' => $badExt,
                'kind' => 'external',
                'current_password' => 'password',
            ])->assertStatus(422);
        }

        $this->actingAs($owner)->postJson('/api/v1/servers', [
            'name' => 'Numeric Alias',
            'alias' => '12345',
            'address' => '10.77.0.13',
            'kind' => 'docker_local',
            'current_password' => 'password',
        ])->assertStatus(422);

        $this->actingAs($owner)->postJson('/api/v1/servers', [
            'name' => 'Bad Log Path',
            'alias' => 'bad-log-box',
            'address' => '10.77.0.13',
            'kind' => 'docker_local',
            'log_path' => $this->keyDir,
            'current_password' => 'password',
        ])->assertStatus(422);
    }

    public function test_scope_and_active_scan_fail_closed_without_user_scope_and_key_isolation_is_enforced(): void
    {
        $user = User::factory()->create();

        // Fail-closed: signed-in user without a minted user scope MUST NOT fall back to shared lab scope.
        app(RunOwnership::class)->actingFor($user->id, function () {
            try {
                HarnessRunner::fromConfig()->scopePath();
                $this->fail('Expected HarnessException when user has no minted scope.');
            } catch (HarnessException $e) {
                $this->assertStringContainsString('OWN-03', $e->getMessage());
            }

            try {
                app(RunInvestigationTool::class)->execute([
                    'skill' => 'port_scan',
                    'target' => 'lab-web-01',
                    'objective' => 'Attempt scan of unowned alias',
                ]);
                $this->fail('Expected ToolException when scanning an unowned alias.');
            } catch (ToolException $e) {
                $this->assertStringContainsString('OWN-04', $e->getMessage());
            }
        });

        // Private key isolation (OWN-03): key inside user_scopes_dir or allowed_log_roots is refused.
        $signer = app(Ed25519ScopeSigner::class);
        $this->expectException(RuntimeException::class);
        $signer->assertPrivateKeyIsolated($this->scopesDir.DIRECTORY_SEPARATOR.'leaked.pem');
    }

    public function test_day_30_reverification_succeeds_after_initial_token_cleared_and_respects_grace_period(): void
    {
        $owner = User::factory()->create();
        $verifier = app(ServerOwnershipVerifier::class);

        $server = Server::create([
            'user_id' => $owner->id,
            'name' => 'Long Lived Host',
            'alias' => 'long-host',
            'address' => '203.0.113.30',
            'kind' => 'external',
        ]);
        $token = $verifier->issueChallenge($server);
        Http::fake([
            'https://203.0.113.30/.well-known/aegis-verify.txt' => Http::sequence()
                ->push($token, 200)   // initial verification
                ->push('Error', 503)  // 1st transient 5xx during re-verify (grace)
                ->push($token, 200),  // 2nd re-verify succeeds using reverify_token_hash
        ]);

        $this->assertTrue($verifier->verifyExternal($server));
        $server->forceFill(['reverify_due_at' => now()->subMinute()])->save();

        // Single 503 does not immediately expire the verified server (grace period = 3).
        $verifier->reverifyDueServers();
        $server->refresh();
        $this->assertSame('verified', $server->verification_status);
        $this->assertSame(1, $server->metadata['reverify_failures'] ?? 0);

        // Subsequent successful re-verification renews the 30-day window and resets failures.
        $verifier->reverifyDueServers();
        $server->refresh();
        $this->assertSame('verified', $server->verification_status);
        $this->assertSame(0, $server->metadata['reverify_failures'] ?? -1);
        $this->assertTrue($server->reverify_due_at->isFuture());
    }

    public function test_per_user_log_partition_blocks_cross_user_and_shared_root_and_rejects_extra_reserved_ips(): void
    {
        $userA = User::factory()->create();
        $userB = User::factory()->create();

        $userALogs = $this->logsDir.DIRECTORY_SEPARATOR."user-{$userA->id}".DIRECTORY_SEPARATOR.'web';
        $userBLogs = $this->logsDir.DIRECTORY_SEPARATOR."user-{$userB->id}".DIRECTORY_SEPARATOR.'secret';
        File::ensureDirectoryExists($userALogs);
        File::ensureDirectoryExists($userBLogs);

        // User A MUST NOT register the shared log root itself or User B's log folder (Issue #47).
        $this->actingAs($userA)->postJson('/api/v1/servers', [
            'name' => 'Shared Root Escape',
            'alias' => 'root-escape',
            'address' => '10.77.0.21',
            'kind' => 'docker_local',
            'log_path' => $this->logsDir,
            'current_password' => 'password',
        ])->assertStatus(422);

        $this->actingAs($userA)->postJson('/api/v1/servers', [
            'name' => 'Cross User Escape',
            'alias' => 'cross-escape',
            'address' => '10.77.0.22',
            'kind' => 'docker_local',
            'log_path' => $userBLogs,
            'current_password' => 'password',
        ])->assertStatus(422);

        // User A registering their own partition succeeds and mints fs: alias.
        $this->actingAs($userA)->postJson('/api/v1/servers', [
            'name' => 'User A Own Logs',
            'alias' => 'user-a-web',
            'address' => '10.77.0.23',
            'kind' => 'docker_local',
            'log_path' => $userALogs,
            'log_alias' => 'user-a-logs',
            'current_password' => 'password',
        ])->assertStatus(201);

        // Even if a DB row directly points at User B's folder, ScopeMinter refuses it.
        Server::create([
            'user_id' => $userA->id,
            'name' => 'Direct DB Cross User',
            'alias' => 'db-cross',
            'address' => '10.77.0.24',
            'kind' => 'docker_local',
            'metadata' => ['log_path' => $userBLogs, 'log_alias' => 'stolen-logs'],
        ]);

        $scopePath = app(ScopeMinter::class)->mintForUser($userA);
        $signed = json_decode((string) file_get_contents($scopePath), true);
        $this->assertSame('fs:'.realpath($userALogs), $signed['aliases']['user-a-logs']);
        $this->assertArrayNotHasKey('stolen-logs', $signed['aliases']);

        // Extra reserved/special IP ranges from Issue #47 MUST NOT be treated as public IPs.
        foreach (['64:ff9b::1', '2002::1', '224.0.0.1', '198.18.0.1', '192.0.0.1', '2001:db8::1'] as $reservedIp) {
            $this->assertFalse(
                ServerOwnershipVerifier::isPublicIp($reservedIp),
                "Expected {$reservedIp} to be rejected as non-public."
            );
        }

        // Null userId in HarnessRunner::scopePath() MUST fail closed when fallback is disabled.
        auth()->logout();
        $this->expectException(HarnessException::class);
        HarnessRunner::fromConfig()->scopePath();
    }

    public function test_dot_segments_through_a_missing_directory_cannot_escape_key_isolation(): void
    {
        // A key path that walks through a folder that does not exist yet and back out with ".."
        // still lands inside public/, so it must be refused (PR #65 review). Windows realpath()
        // already collapses ".." lexically; on Linux (CI) only collapseDotSegments() catches it.
        $this->expectException(RuntimeException::class);
        app(Ed25519ScopeSigner::class)->assertPrivateKeyOutsideWebRoot(
            base_path('does-not-exist-'.uniqid().'/../public/scope_private.pem')
        );
    }
}
