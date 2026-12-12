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
            ->assertSee('Is your lab safe?')
            ->assertSee('Port scan')
            ->assertSee('Log analysis')
            ->assertSee('Version check')
            ->assertSee('href="'.route('login').'"', false)
            ->assertSee('href="'.route('register').'"', false);
    }

    public function test_signed_in_users_get_a_button_into_the_agent_instead(): void
    {
        $this->actingAs(User::factory()->create())->get('/')
            ->assertOk()
            ->assertSee('href="'.route('chat.index').'"', false)
            ->assertDontSee('href="'.route('register').'"', false);
    }

    public function test_logging_in_goes_straight_to_the_agent(): void
    {
        $user = User::factory()->create();

        $this->post('/login', ['email' => $user->email, 'password' => 'password'])
            ->assertRedirect(route('dashboard', absolute: false));
        $this->get(route('dashboard'))->assertRedirect(route('chat.index'));
    }
}
