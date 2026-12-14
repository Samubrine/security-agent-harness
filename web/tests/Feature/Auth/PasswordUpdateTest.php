<?php

namespace Tests\Feature\Auth;

use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Hash;
use Tests\TestCase;

class PasswordUpdateTest extends TestCase
{
    use RefreshDatabase;

    public function test_password_can_be_updated(): void
    {
        $user = User::factory()->create();

        $response = $this
            ->actingAs($user)
            ->from('/profile')
            ->put('/password', [
                'current_password' => 'password',
                'password' => 'a much longer new passphrase',
                'password_confirmation' => 'a much longer new passphrase',
            ]);

        $response
            ->assertSessionHasNoErrors()
            ->assertRedirect('/profile');

        $this->assertTrue(Hash::check('a much longer new passphrase', $user->refresh()->password));
    }

    public function test_correct_password_must_be_provided_to_update_password(): void
    {
        $user = User::factory()->create();

        $response = $this
            ->actingAs($user)
            ->from('/profile')
            ->put('/password', [
                'current_password' => 'wrong-password',
                'password' => 'a much longer new passphrase',
                'password_confirmation' => 'a much longer new passphrase',
            ]);

        $response
            ->assertSessionHasErrorsIn('updatePassword', 'current_password')
            ->assertRedirect('/profile');
    }

    public function test_update_password_error_marks_its_field_invalid(): void
    {
        $user = User::factory()->create();

        $this->actingAs($user)->from('/profile')->followingRedirects()
            ->put('/password', [
                'current_password' => 'wrong-password',
                'password' => 'a much longer new passphrase',
                'password_confirmation' => 'a much longer new passphrase',
            ])
            ->assertSee('id="current_password" name="current_password"', false)
            ->assertSee('aria-invalid="true" aria-describedby="current_password-error"', false)
            ->assertSee('id="current_password-error"', false);
    }
}
