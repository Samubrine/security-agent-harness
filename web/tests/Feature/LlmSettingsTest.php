<?php

namespace Tests\Feature;

use App\Agent\LlmClient;
use App\Models\AuditLog;
use App\Models\User;
use App\Support\LlmProfiles;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

/** Model AI in Pengaturan (#46): pick Local Ollama, Senopati or BYOK; loosening asks for the password (UI-07, GOV-09). */
class LlmSettingsTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();
        config([
            'agent.llm_default_profile' => 'ollama',
            'agent.llm_profiles' => [
                'ollama' => ['label' => 'Lokal (Ollama)', 'base_url' => 'http://127.0.0.1:11434/v1', 'api_key' => 'ollama', 'model' => 'qwen3:8b'],
                'senopati' => ['label' => 'Senopati (ITS)', 'base_url' => 'https://senopati.its.ac.id/llm-gateway/v1', 'api_key' => null, 'model' => 'qwen3:14b'],
                'byok' => ['label' => 'BYOK', 'base_url' => 'https://gateway.example.test/v1', 'api_key' => 'sk-test-secret', 'model' => 'vendor/model-x'],
            ],
        ]);
    }

    public function test_settings_list_the_profiles_with_the_current_one_selected(): void
    {
        $user = User::factory()->create();

        $this->actingAs($user)->get('/profile')->assertOk()
            ->assertSee('Model AI')
            ->assertSee('Lokal (Ollama)')
            ->assertSee('qwen3:8b')
            ->assertSee('vendor/model-x')
            ->assertSee('value="ollama" checked', false)
            ->assertSee('Belum diatur di server')       // Senopati has no key here
            ->assertDontSee('sk-test-secret');            // keys never reach the page
    }

    public function test_moving_from_local_to_a_remote_gateway_requires_the_password(): void
    {
        $user = User::factory()->create();

        $this->actingAs($user)->from('/profile')->patch('/profile/llm', ['llm_profile' => 'byok'])
            ->assertSessionHasErrorsIn('updateLlm', 'current_password');
        $this->actingAs($user)->from('/profile')->patch('/profile/llm', ['llm_profile' => 'byok', 'current_password' => 'wrong'])
            ->assertSessionHasErrorsIn('updateLlm', 'current_password');
        $this->assertNull($user->fresh()->llm_profile);

        $this->actingAs($user)->from('/profile')->patch('/profile/llm', ['llm_profile' => 'byok', 'current_password' => 'password'])
            ->assertSessionHasNoErrors()
            ->assertRedirect('/profile#model-ai');
        $this->assertSame('byok', $user->fresh()->llm_profile);

        $audit = AuditLog::where('event_type', 'governance.llm_profile.updated')->sole();
        $this->assertSame(['from' => 'ollama', 'to' => 'byok', 'remote' => true], array_intersect_key($audit->context, array_flip(['from', 'to', 'remote'])));
        $this->assertStringNotContainsString('sk-test-secret', json_encode($audit->context));
    }

    public function test_moving_back_to_local_needs_no_password(): void
    {
        $user = User::factory()->create(['llm_profile' => 'byok']);

        $this->actingAs($user)->from('/profile')->patch('/profile/llm', ['llm_profile' => 'ollama'])
            ->assertSessionHasNoErrors();
        $this->assertSame('ollama', $user->fresh()->llm_profile);
    }

    public function test_an_unconfigured_or_unknown_profile_is_refused(): void
    {
        $user = User::factory()->create();

        foreach (['senopati', 'nope'] as $profile) {
            $this->actingAs($user)->from('/profile')->patch('/profile/llm', ['llm_profile' => $profile, 'current_password' => 'password'])
                ->assertSessionHasErrorsIn('updateLlm', 'llm_profile');
        }
        $this->assertNull($user->fresh()->llm_profile);
    }

    public function test_the_chat_and_harness_use_the_owners_profile(): void
    {
        $user = User::factory()->create(['llm_profile' => 'byok']);

        $this->assertSame('vendor/model-x', LlmProfiles::configFor($user)['model']);
        $this->assertSame('qwen3:8b', LlmProfiles::configFor(null)['model']);
        // A profile removed from the server falls back to the default instead of failing.
        $this->assertSame('qwen3:8b', LlmProfiles::configFor(User::factory()->make(['llm_profile' => 'gone']))['model']);

        $this->actingAs($user);
        $this->assertSame('vendor/model-x', app(LlmClient::class)->model());
    }
}
