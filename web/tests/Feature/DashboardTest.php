<?php

namespace Tests\Feature;

use App\Models\IngestToken;
use App\Models\SecurityAlert;
use App\Models\Server;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

/** Beranda: counts, task list, Baru disaring AI and Tandai ancaman, all from the owner's alerts. */
class DashboardTest extends TestCase
{
    use RefreshDatabase;

    private function alert(User $user, string $example, array $attributes = []): SecurityAlert
    {
        return SecurityAlert::factory()->for($user)->fromExample($example)->create($attributes);
    }

    public function test_guests_are_sent_to_login(): void
    {
        $this->get('/dashboard')->assertRedirect('/login');
    }

    private function connect(User $user, bool $withToken = true): Server
    {
        $server = Server::create(['user_id' => $user->id, 'name' => 'web', 'alias' => 'web', 'address' => '10.0.0.5']);
        if ($withToken) {
            IngestToken::create(['user_id' => $user->id, 'server_id' => $server->id, 'name' => 't', 'token_hash' => hash('sha256', 'x'.$server->id), 'hmac_secret_encrypted' => 's']);
        }

        return $server;
    }

    public function test_a_new_owner_gets_the_first_use_guide(): void
    {
        $user = User::factory()->create(['name' => 'Fayza Humam', 'email' => 'fayza@example.test']);

        $this->actingAs($user)->get('/dashboard')
            ->assertOk()
            ->assertSee('Selamat datang, Fayza')
            ->assertSee('Langkah 1 dari 3')
            ->assertSee('action="'.route('servers.store').'"', false)
            ->assertDontSee('Aktivitas serangan');

        $server = $this->connect($user, withToken: false);
        $this->actingAs($user)->get('/dashboard')
            ->assertSee('Langkah 2 dari 3')
            ->assertSee('href="'.route('servers.connect', $server).'"', false)
            ->assertSee('Hubungkan log web');
    }

    public function test_empty_beranda_says_there_is_nothing_to_do(): void
    {
        $user = User::factory()->create(['name' => 'Fayza Humam']);
        $this->connect($user);

        $this->actingAs($user)
            ->get('/dashboard')
            ->assertOk()
            ->assertSee('Fayza')
            ->assertSee('Tidak ada yang perlu kamu urus')
            ->assertSee('Belum ada alert yang disaring AI')
            ->assertSee('Belum ada serangan');
    }

    public function test_beranda_counts_tasks_and_filtered_alerts(): void
    {
        $user = User::factory()->create();
        $this->alert($user, 'confirmed_threat_awaiting_approval');
        $this->alert($user, 'false_positive');
        $this->alert($user, 'false_positive');

        $this->actingAs($user)->get('/dashboard')
            ->assertOk()
            ->assertSee('1 hal perlu kamu urus. Sisanya sudah disaring AI.')
            ->assertSee('Dari 3 alert 7 hari terakhir, 2 dinilai aman dan disaring AI. Tinggal 1 hal', false)
            ->assertSee('Tangani: Login SSH dicoba 18 kali', false)
            ->assertSee('Tandai ancaman: Probe halaman web', false)
            ->assertSee('Lihat semua 3 alert')
            ->assertSee('Total 3 alert: Brute force SSH 33%, Probe web 67%', false);
    }

    public function test_beranda_ignores_other_owners_and_old_alerts(): void
    {
        $user = User::factory()->create();
        $this->alert(User::factory()->create(), 'confirmed_threat_awaiting_approval');
        $this->alert($user, 'confirmed_threat_awaiting_approval', ['detected_at' => now()->subDays(10)]);

        $this->actingAs($user)->get('/dashboard')->assertSee('Tidak ada yang perlu kamu urus');
        $this->actingAs($user)->get('/dashboard?waktu=30-hari')->assertSee('1 hal perlu kamu urus');
    }

    public function test_marking_a_filtered_alert_as_threat_puts_it_back_in_the_task_list(): void
    {
        $user = User::factory()->create();
        $alert = $this->alert($user, 'false_positive');

        $this->actingAs($user)
            ->post(route('alerts.resolve', $alert->id), ['resolution' => SecurityAlert::MARKED_THREAT])
            ->assertRedirect(route('alerts.show', $alert->id));

        $this->assertSame(SecurityAlert::MARKED_THREAT, $alert->fresh()->owner_resolution);
        $this->actingAs($user)->get('/dashboard')
            ->assertSee('1 hal perlu kamu urus')
            ->assertSee('Kamu tandai ancaman, AI menilainya aman')
            ->assertSee('Belum ada alert yang disaring AI');
        $this->actingAs($user)->get(route('alerts.show', $alert->id))
            ->assertSee('Tandai selesai');
    }

    public function test_cannot_mark_another_owners_alert(): void
    {
        $alert = $this->alert(User::factory()->create(), 'false_positive');

        $this->actingAs(User::factory()->create())
            ->post(route('alerts.resolve', $alert->id), ['resolution' => SecurityAlert::MARKED_THREAT])
            ->assertNotFound();
        $this->assertNull($alert->fresh()->owner_resolution);
    }

    public function test_repeats_of_one_problem_are_one_task_with_its_score_gain(): void
    {
        $user = User::factory()->create();
        foreach (range(1, 3) as $n) {
            $this->alert($user, 'confirmed_threat_awaiting_approval', ['detected_at' => now()->subHours($n)]);
        }

        $html = $this->actingAs($user)->get('/dashboard')
            ->assertOk()
            ->assertSee('3×')
            ->assertSee('+45 skor')
            ->getContent();

        $this->assertSame(1, substr_count($html, 'Tangani: Login SSH dicoba 18 kali'));
    }
}
