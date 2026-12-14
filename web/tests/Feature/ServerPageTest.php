<?php

namespace Tests\Feature;

use App\Models\IngestToken;
use App\Models\SecurityAlert;
use App\Models\Server;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

/** Server dan log: the owner's servers, adding one, and the Hubungkan log page. */
class ServerPageTest extends TestCase
{
    use RefreshDatabase;

    public function test_guests_are_sent_to_login(): void
    {
        $this->get('/servers')->assertRedirect('/login');
    }

    public function test_empty_page_offers_the_add_form_with_found_addresses(): void
    {
        $user = User::factory()->create(['email' => 'owner@example.test']);

        $this->actingAs($user)->get('/servers', ['REMOTE_ADDR' => '192.168.0.50'])
            ->assertOk()
            ->assertSee('Belum ada server.')
            ->assertSee('action="'.route('servers.store').'"', false)
            ->assertSee('Perangkat ini · 192.168.0.50')
            ->assertSee('Tulis sendiri')
            ->assertSee('name="current_password"', false);
    }

    public function test_adding_a_server_registers_it_unverified_and_goes_to_hubungkan_log(): void
    {
        $user = User::factory()->create();

        $response = $this->actingAs($user)->from('/servers')
            ->post('/servers', ['alias' => 'server-lab', 'address' => '203.0.113.45', 'current_password' => 'password']);

        $server = Server::where('user_id', $user->id)->sole();
        $response->assertRedirect(route('servers.connect', $server))->assertSessionHas('status');
        $this->assertSame('server-lab', $server->alias);
        $this->assertSame('external', $server->kind);
        $this->assertSame('unverified', $server->verification_status);
        $this->assertSame('owner_statement', $server->verification_method);
        $this->assertDatabaseHas('audit_logs', ['event_type' => 'server.registered', 'actor_type' => 'user']);
    }

    public function test_a_private_address_is_registered_as_local(): void
    {
        $user = User::factory()->create();

        $this->actingAs($user)->post('/servers', ['alias' => 'laptop', 'address' => '192.168.0.101', 'current_password' => 'password']);

        $this->assertSame('docker_local', Server::where('user_id', $user->id)->sole()->kind);
    }

    public function test_adding_needs_the_right_password(): void
    {
        $user = User::factory()->create();

        $this->actingAs($user)->post('/servers', ['alias' => 'a', 'address' => '203.0.113.45'])->assertSessionHasErrors('current_password');
        $this->actingAs($user)->post('/servers', ['alias' => 'a', 'address' => '203.0.113.45', 'current_password' => 'salah'])
            ->assertSessionHasErrors(['current_password' => 'Password salah.']);
        $this->assertSame(0, Server::count());
    }

    public function test_adding_rejects_a_bad_name_a_duplicate_a_url_and_an_unusable_address(): void
    {
        $user = User::factory()->create();
        Server::create(['user_id' => $user->id, 'name' => 'server-lab', 'alias' => 'server-lab', 'address' => '10.0.0.1']);
        $post = fn (array $data) => $this->actingAs($user)->post('/servers', $data + ['current_password' => 'password']);

        $post(['alias' => 'server lab!', 'address' => '10.0.0.2'])->assertSessionHasErrors('alias');
        $post(['alias' => '12345', 'address' => '10.0.0.2'])->assertSessionHasErrors('alias');
        $post(['alias' => 'server-lab', 'address' => '10.0.0.2'])->assertSessionHasErrors('alias');
        $post(['alias' => 'baru', 'address' => 'http://x.test/'])->assertSessionHasErrors('address');
        $post(['alias' => 'baru', 'address' => '169.254.169.254'])->assertSessionHasErrors('address');
        $post(['alias' => 'baru', 'address' => '10.0.0.2:99999'])->assertSessionHasErrors('address');
        $post(['alias' => 'baru', 'address' => 'example.com:0'])->assertSessionHasErrors('address');
        $this->assertSame(1, Server::where('user_id', $user->id)->count());
    }

    public function test_hubungkan_log_carries_what_the_snippets_need(): void
    {
        $user = User::factory()->create();
        $server = Server::create(['user_id' => $user->id, 'name' => 'juice-shop', 'alias' => 'juice-shop', 'address' => '10.77.0.14']);
        IngestToken::create(['user_id' => $user->id, 'server_id' => $server->id, 'name' => 'agen', 'token_prefix' => 'aegis_abc', 'token_hash' => hash('sha256', 'a'), 'hmac_secret_encrypted' => 's']);

        $this->actingAs($user)->get(route('servers.connect', $server))
            ->assertOk()
            ->assertSee('Hubungkan log')
            ->assertSee('x-data="logConnect(', false)
            ->assertSee('JUICE_SHOP')
            ->assertSee(str_replace('/', '\\\\\\/', parse_url(route('api.v1.alerts.ingest'), PHP_URL_PATH)), false)
            ->assertSee(str_replace('/', '\\\\\\/', parse_url(route('api.v1.servers.tokens.index', $server->id), PHP_URL_PATH)), false)
            ->assertSee('aegis_abc')
            ->assertDontSee('hmac_secret');
    }

    public function test_hubungkan_log_is_only_for_the_owner(): void
    {
        $server = Server::create(['user_id' => User::factory()->create()->id, 'name' => 'x', 'alias' => 'x', 'address' => '10.0.0.9']);

        $this->actingAs(User::factory()->create())->get(route('servers.connect', $server))->assertNotFound();
    }

    public function test_unconnected_servers_link_to_hubungkan_log(): void
    {
        $user = User::factory()->create();
        $server = Server::create(['user_id' => $user->id, 'name' => 'web', 'alias' => 'web', 'address' => '10.0.0.5']);

        $this->actingAs($user)->get('/servers')
            ->assertSee('href="'.route('servers.connect', $server).'"', false)
            ->assertSee('Hubungkan log web');
    }

    public function test_found_addresses_skip_ones_already_registered(): void
    {
        $user = User::factory()->create();
        Server::create(['user_id' => $user->id, 'name' => 'hp', 'alias' => 'hp', 'address' => '192.168.0.50']);

        $this->actingAs($user)->get('/servers', ['REMOTE_ADDR' => '192.168.0.50'])
            ->assertDontSee('Perangkat ini · 192.168.0.50');
    }

    public function test_it_lists_only_the_owners_servers_with_ownership_and_logs(): void
    {
        $user = User::factory()->create();
        $lab = Server::create(['user_id' => $user->id, 'name' => 'server-lab', 'alias' => 'server-lab', 'address' => '203.0.113.45', 'verification_status' => 'verified']);
        Server::create(['user_id' => $user->id, 'name' => 'vps-baru', 'alias' => 'vps-baru', 'address' => '198.51.100.7', 'verification_status' => 'pending']);
        Server::create(['user_id' => User::factory()->create()->id, 'name' => 'orang-lain', 'alias' => 'orang-lain', 'address' => '192.0.2.1']);
        IngestToken::create(['user_id' => $user->id, 'server_id' => $lab->id, 'name' => 'agen', 'token_hash' => hash('sha256', 'a'), 'hmac_secret_encrypted' => 's', 'last_used_at' => now()->subMinutes(2)]);
        SecurityAlert::factory()->for($user)->create(['server_id' => $lab->id]);

        $this->actingAs($user)->get('/servers')
            ->assertOk()
            ->assertSee('server-lab')
            ->assertSee('Terverifikasi')
            ->assertSee('vps-baru')
            ->assertSee('Menunggu bukti')
            ->assertSee('1 pengirim log')
            ->assertSee('dari 2 terdaftar')
            ->assertDontSee('orang-lain');
    }

    public function test_unverified_servers_offer_verifikasi_and_verified_ones_do_not(): void
    {
        $user = User::factory()->create();
        Server::create(['user_id' => $user->id, 'name' => 'dvwa', 'alias' => 'dvwa', 'address' => '10.77.0.13', 'kind' => 'docker_local']);
        Server::create(['user_id' => $user->id, 'name' => 'aman', 'alias' => 'aman', 'address' => '203.0.113.9', 'verification_status' => 'verified']);

        $this->actingAs($user)->get('/servers')
            ->assertSee('aria-label="Verifikasi dvwa"', false)
            ->assertDontSee('aria-label="Verifikasi aman"', false)
            ->assertSee('x-data="verifyServer"', false);
    }

    public function test_an_external_server_gets_a_token_file_challenge_that_is_reused(): void
    {
        $user = User::factory()->create();
        $server = Server::create(['user_id' => $user->id, 'name' => 'vps', 'alias' => 'vps', 'address' => 'vps.example.com', 'kind' => 'external']);

        $first = $this->actingAs($user)->postJson(route('servers.challenge', $server))
            ->assertOk()
            ->assertJsonPath('url', 'https://vps.example.com/.well-known/aegis-verify.txt')
            ->json('token');
        $this->assertStringStartsWith('aegis-verify-', $first);
        $this->assertSame('pending', $server->fresh()->verification_status);

        $this->actingAs($user)->postJson(route('servers.challenge', $server))->assertJsonPath('token', $first);
    }

    public function test_the_challenge_is_only_for_the_owners_external_servers(): void
    {
        $owner = User::factory()->create();
        $external = Server::create(['user_id' => $owner->id, 'name' => 'vps', 'alias' => 'vps', 'address' => 'vps.example.com', 'kind' => 'external']);
        $local = Server::create(['user_id' => $owner->id, 'name' => 'dvwa', 'alias' => 'dvwa', 'address' => '10.77.0.13', 'kind' => 'docker_local']);

        $this->actingAs(User::factory()->create())->postJson(route('servers.challenge', $external))->assertNotFound();
        $this->actingAs($owner)->postJson(route('servers.challenge', $local))->assertStatus(422);
    }

    public function test_adding_a_server_throttles_password_guesses(): void
    {
        $user = User::factory()->create();

        foreach (range(1, 10) as $i) {
            $this->actingAs($user)->post('/servers', ['alias' => 'g'.$i, 'address' => '10.0.0.9', 'current_password' => 'salah'])
                ->assertSessionHasErrors('current_password');
        }
        $this->actingAs($user)->post('/servers', ['alias' => 'g11', 'address' => '10.0.0.9', 'current_password' => 'salah'])
            ->assertStatus(429);
    }
}
