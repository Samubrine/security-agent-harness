<?php

namespace Tests\Feature;

use App\Models\ActionApproval;
use App\Models\AuditLog;
use App\Models\ChatMessage;
use App\Models\ChatSession;
use App\Models\IngestToken;
use App\Models\InvestigationRun;
use App\Models\SecurityAlert;
use App\Models\Server;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Vite;
use Tests\TestCase;

/**
 * Security headers (M-05), per-server token API (UI-05), Laravel Policies (AUTHZ-02),
 * read-only audit log API (AUD-01..02), and scheduled re-verification (OWN-05).
 */
class AuthGovernanceHardeningTest extends TestCase
{
    use RefreshDatabase;

    public function test_security_response_headers_are_present_and_hsts_is_sent_on_https(): void
    {
        $http = $this->get('/');
        $http->assertOk()
            ->assertHeader('X-Content-Type-Options', 'nosniff')
            ->assertHeader('X-Frame-Options', 'DENY')
            ->assertHeader('Referrer-Policy', 'strict-origin-when-cross-origin')
            ->assertHeader('Content-Security-Policy');
        $csp = (string) $http->headers->get('Content-Security-Policy');
        $this->assertMatchesRegularExpression("/script-src 'self' 'nonce-[A-Za-z0-9+\/=]+' 'unsafe-eval';/", $csp);
        $this->assertStringNotContainsString("script-src 'self' 'unsafe-inline'", $csp);
        preg_match("/'nonce-([A-Za-z0-9+\/=]+)'/", $csp, $m);
        $this->assertNotEmpty($m[1] ?? '');
        // The rendered inline theme script must carry the exact per-request CSP nonce.
        $http->assertSee('nonce="'.$m[1].'"', false);
        $this->assertCount(1, $http->headers->all('X-Content-Type-Options'));
        $this->assertCount(1, $http->headers->all('Content-Security-Policy'));
        $this->assertFalse($http->headers->has('Strict-Transport-Security'));

        $https = $this->get('https://aegis.test/');
        $https->assertOk()
            ->assertHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }

    public function test_vite_script_tags_carry_the_per_request_csp_nonce(): void
    {
        $hotFile = storage_path('app/test-vite-csp-hot');
        file_put_contents($hotFile, 'http://127.0.0.1:5173');

        try {
            $this->withVite();
            Vite::useHotFile($hotFile);

            $response = $this->get('/');
            $response->assertOk();
            $csp = (string) $response->headers->get('Content-Security-Policy');
            preg_match("/'nonce-([A-Za-z0-9+\/=]+)'/", $csp, $m);
            $nonce = $m[1] ?? '';
            $this->assertNotEmpty($nonce);

            // Both the inline theme script and Vite-injected module scripts must carry the exact CSP nonce.
            $html = $response->getContent();
            $this->assertStringContainsString('<script nonce="'.$nonce.'">', $html);
            $this->assertStringContainsString('src="http://127.0.0.1:5173/resources/js/app.js" nonce="'.$nonce.'"', $html);
        } finally {
            @unlink($hotFile);
        }
    }

    public function test_per_server_token_api_enforces_password_confirmation_single_display_and_cross_account_404(): void
    {
        $owner = User::factory()->create();
        $other = User::factory()->create();
        $server = Server::create([
            'user_id' => $owner->id,
            'name' => 'Lab Web 01',
            'alias' => 'lab-web-01',
            'address' => '10.77.0.11',
            'kind' => 'docker_local',
        ]);

        // Cross-account access returns 404 (AUTHZ-04).
        $this->actingAs($other)->getJson("/api/v1/servers/{$server->id}/tokens")->assertNotFound();
        $this->actingAs($other)->postJson("/api/v1/servers/{$server->id}/tokens", [
            'current_password' => 'password',
        ])->assertNotFound();

        // Wrong password rejected (AUTHN-07).
        $this->actingAs($owner)->postJson("/api/v1/servers/{$server->id}/tokens", [
            'name' => 'collector',
            'current_password' => 'wrong-password',
        ])->assertStatus(422);

        // Create displays token and hmac_secret once (UI-05) with no-store cache headers.
        $created = $this->actingAs($owner)->postJson("/api/v1/servers/{$server->id}/tokens", [
            'name' => 'collector',
            'current_password' => 'password',
        ])->assertStatus(201);
        $this->assertStringContainsString('no-store', (string) $created->headers->get('Cache-Control'));

        $tokenId = $created->json('id');
        $this->assertNotEmpty($created->json('token'));
        $this->assertNotEmpty($created->json('hmac_secret'));

        // Listing never exposes raw token or secret.
        $list = $this->actingAs($owner)->getJson("/api/v1/servers/{$server->id}/tokens")
            ->assertOk()
            ->assertJsonCount(1, 'data')
            ->assertJsonPath('data.0.active', true);
        $this->assertArrayNotHasKey('token', $list->json('data.0'));
        $this->assertArrayNotHasKey('hmac_secret', $list->json('data.0'));
        $this->assertArrayNotHasKey('token_hash', $list->json('data.0'));

        // Revoke requires password and marks token inactive (ING-07).
        $this->actingAs($other)->deleteJson("/api/v1/servers/{$server->id}/tokens/{$tokenId}", [
            'current_password' => 'password',
        ])->assertNotFound();

        $this->actingAs($owner)->deleteJson("/api/v1/servers/{$server->id}/tokens/{$tokenId}", [
            'current_password' => 'password',
        ])->assertOk();

        $this->actingAs($owner)->getJson("/api/v1/servers/{$server->id}/tokens")
            ->assertOk()
            ->assertJsonPath('data.0.active', false);
    }

    public function test_laravel_policies_enforce_strict_owner_isolation(): void
    {
        $owner = User::factory()->create();
        $other = User::factory()->create();

        $server = Server::create([
            'user_id' => $owner->id,
            'name' => 'Box',
            'alias' => 'box-01',
            'address' => '10.77.0.11',
        ]);
        $session = ChatSession::factory()->for($owner)->create();
        $alert = SecurityAlert::create([
            'user_id' => $owner->id,
            'server_id' => $server->id,
            'alert_id' => 'siem-policy-test-01',
            'siem_source' => 'aegis-siem',
            'rule_id' => 'R1',
            'rule_name' => 'Rule 1',
            'siem_severity' => 'low',
            'host_alias' => 'box-01',
            'pipeline_status' => 'queued',
            'detected_at' => now(),
            'inbound_payload' => [],
        ]);
        $approval = ActionApproval::create([
            'user_id' => $owner->id,
            'security_alert_id' => $alert->id,
            'alert_id' => $alert->alert_id,
            'action_id' => 'act-policy-01',
            'action_type' => 'block_source_ip',
            'target_alias' => 'box-01',
            'args_hash' => str_repeat('a', 64),
            'prompt_shown' => 'test',
            'decision' => 'pending',
            'expires_at' => now()->addMinutes(15),
        ]);

        $this->assertTrue(Gate::forUser($owner)->allows('view', $server));
        $this->assertFalse(Gate::forUser($other)->allows('view', $server));
        $this->assertTrue(Gate::forUser($owner)->allows('view', $session));
        $this->assertFalse(Gate::forUser($other)->allows('view', $session));
        $this->assertTrue(Gate::forUser($owner)->allows('resolve', $alert));
        $this->assertFalse(Gate::forUser($other)->allows('resolve', $alert));
        $this->assertTrue(Gate::forUser($owner)->allows('decide', $approval));
        $this->assertFalse(Gate::forUser($other)->allows('decide', $approval));

        // HTTP-level enforcement: cross-account requests to all Policy-protected routes return 404.
        [$token] = IngestToken::issue($server, 'policy-test-token');
        $message = ChatMessage::create([
            'chat_session_id' => $session->id,
            'role' => 'assistant',
            'content' => 'Pending question',
            'sequence_number' => 1,
        ]);
        $invRun = InvestigationRun::create([
            'user_id' => $owner->id,
            'run_id' => 'run-20261213T120000-abcd',
            'source' => 'workspace',
        ]);

        $this->actingAs($other)->postJson("/api/v1/servers/{$server->id}/verify")->assertNotFound();
        $this->actingAs($other)->getJson("/api/v1/servers/{$server->id}/tokens")->assertNotFound();
        $this->actingAs($other)->postJson("/api/v1/servers/{$server->id}/tokens", [
            'current_password' => 'password',
        ])->assertNotFound();
        $this->actingAs($other)->deleteJson("/api/v1/servers/{$server->id}/tokens/{$token->id}", [
            'current_password' => 'password',
        ])->assertNotFound();
        $this->actingAs($other)->getJson("/api/v1/alerts/{$alert->alert_id}")->assertNotFound();
        $this->actingAs($other)->postJson("/api/v1/alerts/{$alert->alert_id}/actions/{$approval->action_id}/resolve", [
            'decision' => 'decline',
            'current_password' => 'password',
        ])->assertNotFound();
        $this->actingAs($other)->get("/chat/{$session->id}")->assertNotFound();
        $this->actingAs($other)->post("/chat/{$session->id}/message", ['content' => 'hi there'])->assertNotFound();
        $this->actingAs($other)->post("/chat/{$session->id}/messages/{$message->id}/resolve", ['decision' => 'decline'])->assertNotFound();
        $this->actingAs($other)->getJson("/investigations/runs/{$invRun->run_id}")->assertNotFound();

        // Proves controllers actually invoke Gate/Policies across all 9 ID routes + audit-logs + investigations.
        Gate::before(fn () => false);
        $this->actingAs($owner)->postJson("/api/v1/servers/{$server->id}/verify")->assertNotFound();
        $this->actingAs($owner)->getJson("/api/v1/servers/{$server->id}/tokens")->assertNotFound();
        $this->actingAs($owner)->postJson("/api/v1/servers/{$server->id}/tokens", [
            'current_password' => 'password',
        ])->assertNotFound();
        $this->actingAs($owner)->deleteJson("/api/v1/servers/{$server->id}/tokens/{$token->id}", [
            'current_password' => 'password',
        ])->assertNotFound();
        $this->actingAs($owner)->getJson("/api/v1/alerts/{$alert->alert_id}")->assertNotFound();
        $this->actingAs($owner)->postJson("/api/v1/alerts/{$alert->alert_id}/actions/{$approval->action_id}/resolve", [
            'decision' => 'decline',
            'current_password' => 'password',
        ])->assertNotFound();
        $this->actingAs($owner)->get("/chat/{$session->id}")->assertNotFound();
        $this->actingAs($owner)->post("/chat/{$session->id}/message", ['content' => 'hi there'])->assertNotFound();
        $this->actingAs($owner)->post("/chat/{$session->id}/messages/{$message->id}/resolve", ['decision' => 'decline'])->assertNotFound();
        $this->actingAs($owner)->getJson('/api/v1/audit-logs')->assertForbidden();
        $this->actingAs($owner)->getJson('/investigations/runs')->assertForbidden();
        $this->actingAs($owner)->getJson("/investigations/runs/{$invRun->run_id}")->assertNotFound();
    }

    public function test_audit_log_api_is_read_only_and_isolated_per_user(): void
    {
        $owner = User::factory()->create();
        $other = User::factory()->create();

        AuditLog::create(['user_id' => $owner->id, 'event_type' => 'server.verified', 'actor_type' => 'user']);
        AuditLog::create(['user_id' => $other->id, 'event_type' => 'server.verified', 'actor_type' => 'user']);

        $this->actingAs($owner)->getJson('/api/v1/audit-logs')
            ->assertOk()
            ->assertJsonCount(1, 'data')
            ->assertJsonPath('data.0.event_type', 'server.verified');

        // AUD-02: no write/delete routes on audit logs.
        $this->actingAs($owner)->deleteJson('/api/v1/audit-logs')->assertStatus(405);
    }

    public function test_reverify_due_servers_command_runs_cleanly(): void
    {
        $this->assertSame(0, Artisan::call('aegis:servers-reverify'));
    }

    public function test_vite_dev_origin_in_csp_is_limited_to_loopback_hosts(): void
    {
        $hotFile = storage_path('app/test-vite-csp-hot-host');
        $this->app['env'] = 'local';

        try {
            $this->withVite();
            Vite::useHotFile($hotFile);

            file_put_contents($hotFile, 'http://127.0.0.1:5173');
            $csp = (string) $this->get('/')->headers->get('Content-Security-Policy');
            $this->assertStringContainsString('http://127.0.0.1:5173', $csp);
            $this->assertStringContainsString('ws://127.0.0.1:5173', $csp);

            foreach (['http://evil.test:5173', 'http://127.0.0.1:99999'] as $hot) {
                file_put_contents($hotFile, $hot);
                $csp = (string) $this->get('/')->headers->get('Content-Security-Policy');
                $this->assertStringNotContainsString('evil.test', $csp);
                $this->assertStringNotContainsString('127.0.0.1', $csp);
            }

            file_put_contents($hotFile, 'http://127.0.0.1:5173; script-src *');
            $this->assertStringNotContainsString('script-src *', (string) $this->get('/')->headers->get('Content-Security-Policy'));
        } finally {
            $this->app['env'] = 'testing';
            @unlink($hotFile);
        }
    }
}
