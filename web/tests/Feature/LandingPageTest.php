<?php

namespace Tests\Feature;

use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

class LandingPageTest extends TestCase
{
    use RefreshDatabase;

    public function test_visitors_see_the_landing_page_with_login_and_signup(): void
    {
        $this->get('/')
            ->assertOk()
            ->assertSee('Server kecil, dijaga seperti punya tim keamanan.')
            ->assertSee('SIEM mengumpulkan')
            ->assertSee('AI mengeskalasi')
            ->assertSee('AI menginvestigasi')
            ->assertSee('href="'.route('login').'"', false)
            ->assertSee('href="'.route('register').'"', false);
    }

    public function test_signed_in_users_get_a_button_into_their_alerts_instead(): void
    {
        $this->actingAs(User::factory()->create())->get('/')
            ->assertOk()
            ->assertSee('href="'.route('alerts.index').'"', false)
            ->assertDontSee('href="'.route('register').'"', false);
    }

    public function test_logging_in_lands_on_beranda(): void
    {
        $user = User::factory()->create();

        $this->post('/login', ['email' => $user->email, 'password' => 'password'])
            ->assertRedirect(route('dashboard', absolute: false));
        $this->get(route('dashboard'))->assertOk()->assertSee('Selamat');
    }
}
