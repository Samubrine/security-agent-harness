<?php

namespace Tests\Feature;

use App\Models\AuditLog;
use App\Models\User;
use App\Support\Audit;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

/**
 * AUD-01..03: authentication events are recorded, and no credential reaches the log.
 */
class AuditTrailTest extends TestCase
{
    use RefreshDatabase;

    public function test_login_success_and_failure_are_recorded_without_the_password(): void
    {
        $user = User::factory()->create(['email' => 'owner@example.com']);

        $this->post('/login', ['email' => 'owner@example.com', 'password' => 'not-the-password']);
        $this->post('/login', ['email' => 'owner@example.com', 'password' => 'password']);

        $failed = AuditLog::where('event_type', 'auth.login.failed')->sole();
        $this->assertSame('owner@example.com', $failed->context['email']);
        $this->assertSame('anonymous', $failed->actor_type);

        $this->assertSame($user->id, AuditLog::where('event_type', 'auth.login.succeeded')->sole()->user_id);

        $everything = json_encode(AuditLog::all()->toArray());
        $this->assertStringNotContainsString('not-the-password', $everything);
    }

    public function test_logout_and_password_change_are_recorded(): void
    {
        $user = User::factory()->create();

        $this->actingAs($user)->put('/password', [
            'current_password' => 'password',
            'password' => 'a much longer new passphrase',
            'password_confirmation' => 'a much longer new passphrase',
        ])->assertSessionHasNoErrors();
        $this->actingAs($user)->post('/logout');

        $this->assertSame(
            ['auth.password.changed', 'auth.logout'],
            AuditLog::where('user_id', $user->id)->orderBy('id')->pluck('event_type')->all(),
        );
        $this->assertStringNotContainsString('a much longer new passphrase', json_encode(AuditLog::all()->toArray()));
    }

    public function test_secret_like_context_keys_are_dropped(): void
    {
        Audit::record('test.event', null, 'system', null, [
            'reason' => 'kept',
            'password' => 'dropped',
            'nested' => ['api_key' => 'dropped', 'host' => 'kept'],
            'X-AEGIS-Signature' => 'dropped',
        ]);

        $this->assertSame(
            ['reason' => 'kept', 'nested' => ['host' => 'kept']],
            AuditLog::sole()->context,
        );
    }
}
