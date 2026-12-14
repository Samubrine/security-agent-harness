<?php

namespace Tests\Feature\Auth;

use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

class RegistrationTest extends TestCase
{
    use RefreshDatabase;

    public function test_registration_screen_can_be_rendered(): void
    {
        $response = $this->get('/register');

        $response->assertStatus(200);
    }

    public function test_new_users_can_register(): void
    {
        $response = $this->post('/register', [
            'name' => 'Test User',
            'email' => 'test@example.com',
            'password' => 'correct horse battery staple',
            'password_confirmation' => 'correct horse battery staple',
            'ownership' => '1',
        ]);

        $this->assertAuthenticated();
        $response->assertRedirect(route('dashboard', absolute: false));
    }

    public function test_a_password_shorter_than_15_characters_is_rejected(): void
    {
        // T-03 / AUTHN-01: 15 characters while the password is the only factor.
        $this->post('/register', [
            'name' => 'Test User',
            'email' => 'short@example.com',
            'password' => 'fourteen-chars',
            'password_confirmation' => 'fourteen-chars',
        ])->assertSessionHasErrors('password');

        $this->assertGuest();
    }

    public function test_a_breached_password_is_rejected(): void
    {
        // T-03 / AUTHN-03: a password listed by Have I Been Pwned is refused, however long.
        $password = 'correct horse battery staple';
        $sha1 = strtoupper(sha1($password));
        $this->pwnedRange = substr($sha1, 5).':3861';

        $this->post('/register', [
            'name' => 'Test User',
            'email' => 'breached@example.com',
            'password' => $password,
            'password_confirmation' => $password,
        ])->assertSessionHasErrors('password');

        $this->assertGuest();
    }

    public function test_composition_rules_are_not_enforced(): void
    {
        // AUTHN-02: a long lowercase passphrase is enough.
        $this->post('/register', [
            'name' => 'Test User',
            'email' => 'passphrase@example.com',
            'password' => 'just some lowercase words',
            'password_confirmation' => 'just some lowercase words',
            'ownership' => '1',
        ]);

        $this->assertAuthenticated();
    }

    public function test_registration_requires_the_ownership_attestation(): void
    {
        $this->post('/register', [
            'name' => 'Test User',
            'email' => 'noattest@example.com',
            'password' => 'correct horse battery staple',
            'password_confirmation' => 'correct horse battery staple',
        ])->assertSessionHasErrors('ownership');

        $this->assertGuest();
    }
}
