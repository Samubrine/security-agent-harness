<?php

namespace Tests\Feature;

use App\Models\IngestToken;
use App\Models\SecurityAlert;
use App\Models\Server;
use App\Models\User;
use App\Support\SecurityScore;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

/** Skor keamanan: 100 minus what is still waiting for the owner, read-only over their alerts. */
class SecurityScoreTest extends TestCase
{
    use RefreshDatabase;

    private function alert(User $user, string $example, array $attributes = []): SecurityAlert
    {
        return SecurityAlert::factory()->for($user)->fromExample($example)->create($attributes);
    }

    public function test_no_server_and_no_alerts_gives_no_score(): void
    {
        $user = User::factory()->create();

        $this->assertNull(SecurityScore::for($user)->value);
        $this->actingAs($user)->get('/dashboard')
            ->assertOk()
            ->assertSee('Selamat datang')
            ->assertDontSee('/100');
    }

    public function test_a_connected_server_with_nothing_open_scores_100(): void
    {
        $user = User::factory()->create();
        $server = Server::create(['user_id' => $user->id, 'name' => 'web', 'alias' => 'web', 'address' => '10.0.0.5']);
        IngestToken::create(['user_id' => $user->id, 'server_id' => $server->id, 'name' => 't', 'token_hash' => hash('sha256', 'x'), 'hmac_secret_encrypted' => 's']);

        $score = SecurityScore::for($user);
        $this->assertSame(100, $score->value);
        $this->assertSame('baik', $score->grade());
    }

    public function test_gain_is_what_handling_those_alerts_would_add(): void
    {
        $user = User::factory()->create();
        $a = $this->alert($user, 'confirmed_threat_awaiting_approval');
        $b = $this->alert($user, 'confirmed_threat_awaiting_approval');

        $score = SecurityScore::for($user);
        $this->assertSame(70, $score->value);
        $this->assertSame(15, $score->gainFrom($user, [$a->id]));
        $this->assertSame(30, $score->gainFrom($user, [$a->id, $b->id]));
    }

    public function test_open_alerts_lower_the_score_and_handled_or_filtered_ones_do_not(): void
    {
        $user = User::factory()->create();
        $this->alert($user, 'confirmed_threat_awaiting_approval');      // open, tinggi: -15
        $this->alert($user, 'confirmed_threat_auto_handled');           // open, sedang: -6
        $this->alert($user, 'false_positive');                          // filtered: 0
        $this->alert($user, 'confirmed_threat_tier3_advisory', ['owner_resolution' => 'resolved']); // done: 0

        $score = SecurityScore::for($user);
        $this->assertSame(79, $score->value);
        $this->assertSame('cukup', $score->grade());
        $this->assertSame([
            ['label' => '1 alert tinggi belum ditangani', 'points' => 15],
            ['label' => '1 alert sedang belum ditangani', 'points' => 6],
        ], $score->deductions);

        $this->actingAs($user)->get('/dashboard')
            ->assertSee('Skor keamanan 79 dari 100, kategori cukup')
            ->assertSee('1 alert tinggi belum ditangani');
    }

    public function test_high_alerts_left_for_a_day_cost_extra_and_penalties_are_capped(): void
    {
        $user = User::factory()->create();
        foreach (range(1, 5) as $i) {
            $this->alert($user, 'confirmed_threat_awaiting_approval', ['alert_id' => 'siem-old-'.$i, 'detected_at' => now()->subHours(30)]);
        }

        // 5 open high alerts: -45 (cap, not -75), all older than 24 h: -15 (cap, not -25).
        $score = SecurityScore::for($user);
        $this->assertSame(40, $score->value);
        $this->assertSame('buruk', $score->grade());
    }

    public function test_score_ignores_other_owners_alerts(): void
    {
        $user = User::factory()->create();
        $this->alert($user, 'false_positive');
        $this->alert(User::factory()->create(), 'confirmed_threat_awaiting_approval');

        $this->assertSame(100, SecurityScore::for($user)->value);
    }
}
