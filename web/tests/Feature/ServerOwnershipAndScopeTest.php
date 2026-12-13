<?php

namespace Tests\Feature;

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

    private string $privateKey;

    private string $publicKey;

    protected function setUp(): void
    {
        parent::setUp();

        $base = sys_get_temp_dir().DIRECTORY_SEPARATOR.'aegis-own-test-'.uniqid();
        $this->keyDir = $base.DIRECTORY_SEPARATOR.'keys';
        $this->scopesDir = $base.DIRECTORY_SEPARATOR.'scopes';
        $this->privateKey = $this->keyDir.DIRECTORY_SEPARATOR.'scope_ed25519_private.pem';
        $this->publicKey = $this->keyDir.DIRECTORY_SEPARATOR.'scope_ed25519_public.pem';

        app(Ed25519ScopeSigner::class)->generateKeypair($this->privateKey, $this->publicKey);

        config([
            'agent.harness.private_key' => $this->privateKey,
            'agent.harness.public_key' => $this->publicKey,
            'agent.harness.user_scopes_dir' => $this->scopesDir,
        ]);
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
        Server::create([
            'user_id' => $user->id,
            'name' => 'Unverified Server',
            'alias' => 'unverified-box',
            'address' => '10.77.0.55',
            'kind' => 'external',
            'verification_status' => 'unverified',
            'metadata' => ['log_path' => '/lab/logs', 'log_alias' => 'unverified-logs'],
        ]);

        // OWN-04 / T-10: minted scope omits net: alias for unverified server, keeping only passive fs: log alias.
        $scopePath = app(ScopeMinter::class)->mintForUser($user);
        $signed = json_decode((string) file_get_contents($scopePath), true);
        $this->assertArrayNotHasKey('unverified-box', $signed['aliases']);
        $this->assertSame('fs:/lab/logs', $signed['aliases']['unverified-logs']);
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
}
