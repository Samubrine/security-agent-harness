<?php

namespace Tests\Feature;

use App\Agent\Harness\HarnessException;
use App\Agent\Harness\HarnessRunner;
use App\Agent\LlmClient;
use App\Agent\LlmException;
use App\Agent\Progress;
use App\Agent\ToolRegistry;
use App\Jobs\ProcessSecurityAlertJob;
use App\Models\AuditLog;
use App\Models\SecurityAlert;
use App\Models\User;
use App\Support\LlmProfiles;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Process\PendingProcess;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Process;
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

    public function test_unavailable_local_profile_fails_closed_instead_of_falling_back_to_remote_default(): void
    {
        $user = User::factory()->create(['llm_profile' => 'ollama']);

        $scenarios = [
            'empty model' => [
                'ollama' => ['label' => 'Lokal (Ollama)', 'base_url' => 'http://127.0.0.1:11434/v1', 'api_key' => 'ollama', 'model' => ''],
                'byok' => ['label' => 'BYOK', 'base_url' => 'https://gateway.example.test/v1', 'api_key' => 'sk-test-secret', 'model' => 'vendor/model-x'],
            ],
            'empty base_url' => [
                'ollama' => ['label' => 'Lokal (Ollama)', 'base_url' => '', 'api_key' => 'ollama', 'model' => 'qwen3:8b'],
                'byok' => ['label' => 'BYOK', 'base_url' => 'https://gateway.example.test/v1', 'api_key' => 'sk-test-secret', 'model' => 'vendor/model-x'],
            ],
            'removed from server' => [
                'byok' => ['label' => 'BYOK', 'base_url' => 'https://gateway.example.test/v1', 'api_key' => 'sk-test-secret', 'model' => 'vendor/model-x'],
            ],
        ];

        foreach ($scenarios as $label => $profiles) {
            config([
                'agent.llm_default_profile' => 'byok',
                'agent.llm_profiles' => $profiles,
                'agent.harness.planner' => 'llm',
            ]);

            $this->assertSame('ollama', LlmProfiles::currentKey($user), $label);
            $this->assertFalse(LlmProfiles::remote('ollama'), $label);

            $cfg = LlmProfiles::configFor($user);
            $this->assertFalse($cfg['available'], $label);
            $this->assertSame('', $cfg['base_url'], $label);
            $this->assertSame('', $cfg['model'], $label);
            $this->assertNull($cfg['api_key'], $label);

            // LlmClient refuses without sending any HTTP request to a remote endpoint.
            Http::fake();
            $this->actingAs($user);
            $this->app->forgetScopedInstances();
            try {
                LlmClient::fromConfig($user)->chat([['role' => 'user', 'content' => 'hello']]);
                $this->fail("Expected LlmException for {$label}");
            } catch (LlmException $e) {
                $this->assertStringContainsString('No usable LLM profile', $e->getMessage());
            }
            Http::assertNothingSent();

            // HarnessRunner refuses when LLM planner is enabled without falling back to remote.
            Process::fake();
            try {
                HarnessRunner::fromConfig()->run('port_scan', 'check', 'lab-web-01');
                $this->fail("Expected HarnessException for {$label}");
            } catch (HarnessException $e) {
                $this->assertStringContainsString('No usable LLM profile', $e->getMessage());
            }
            Process::assertNothingRan();

            // ProcessSecurityAlertJob marks alert failed without spawning a subprocess.
            $alert = SecurityAlert::create([
                'user_id' => $user->id,
                'alert_id' => 'siem-fail-closed-'.md5($label),
                'siem_source' => 'aegis-siem',
                'rule_id' => 'SIEM-1',
                'rule_name' => 'Test alert',
                'siem_severity' => 'high',
                'host_alias' => 'lab-web-01',
                'pipeline_status' => 'queued',
                'detected_at' => '2026-12-13T08:15:22Z',
                'inbound_payload' => ['alert_id' => 'siem-fail-closed-'.md5($label)],
            ]);
            (new ProcessSecurityAlertJob($alert->id))->handle();
            Process::assertNothingRan();
            $this->assertSame('failed', $alert->fresh()->pipeline_status, $label);

            // Switching from the unavailable local profile to a remote profile still requires password confirmation (GOV-09).
            $this->actingAs($user)->from('/profile')->patch('/profile/llm', ['llm_profile' => 'byok'])
                ->assertSessionHasErrorsIn('updateLlm', 'current_password');
        }

        // With the password, the owner can explicitly approve moving to remote.
        $this->actingAs($user)->from('/profile')->patch('/profile/llm', ['llm_profile' => 'byok', 'current_password' => 'password'])
            ->assertSessionHasNoErrors();
        $this->assertSame('byok', $user->fresh()->llm_profile);
    }

    public function test_is_available_requires_model_and_default_key_checks_availability(): void
    {
        config([
            'agent.llm_default_profile' => 'senopati',
            'agent.llm_profiles' => [
                'senopati' => ['label' => 'Senopati', 'base_url' => 'https://senopati.its.ac.id/llm-gateway/v1', 'api_key' => null, 'model' => 'qwen3:14b'],
                'ollama' => ['label' => 'Ollama', 'base_url' => 'http://127.0.0.1:11434/v1', 'api_key' => 'ollama', 'model' => ''],
                'byok' => ['label' => 'BYOK', 'base_url' => 'https://gateway.example.test/v1', 'api_key' => 'sk-test', 'model' => 'vendor/model-x'],
            ],
        ]);

        $all = LlmProfiles::all();
        $this->assertFalse($all['ollama']['available']);
        $this->assertFalse($all['senopati']['available']);
        $this->assertTrue($all['byok']['available']);
        $this->assertSame('byok', LlmProfiles::defaultKey());

        // A local default must not silently promote to a remote profile when local is unavailable.
        config(['agent.llm_default_profile' => 'ollama']);
        $this->assertSame('ollama', LlmProfiles::defaultKey());
        $this->assertFalse(LlmProfiles::configFor(null)['available']);
    }

    public function test_topbar_model_pill_shows_the_users_active_profile_model(): void
    {
        config(['agent.llm.model' => 'global-default-model']);
        $byokUser = User::factory()->create(['llm_profile' => 'byok']);
        $ollamaUser = User::factory()->create(['llm_profile' => 'ollama']);

        $this->actingAs($byokUser)->get('/profile')->assertOk()
            ->assertSee('<span class="agent-model">vendor/model-x</span>', false);

        $this->app->forgetScopedInstances();
        $this->actingAs($ollamaUser)->get('/profile')->assertOk()
            ->assertSee('<span class="agent-model">qwen3:8b</span>', false);

        // Unavailable local profile must not display the remote default model in the topbar.
        config([
            'agent.llm_default_profile' => 'byok',
            'agent.llm_profiles.ollama.model' => '',
        ]);
        $this->app->forgetScopedInstances();
        $this->actingAs($ollamaUser)->get('/profile')->assertOk()
            ->assertSee('<span class="agent-model">Model belum diatur</span>', false);
    }

    public function test_tool_registry_and_progress_are_scoped_across_users_and_scope_resets(): void
    {
        config(['agent.harness.planner' => 'llm']);
        $userA = User::factory()->create(['llm_profile' => 'ollama']);
        $userB = User::factory()->create(['llm_profile' => 'byok']);

        $commands = [];
        Process::fake(function (PendingProcess $process) use (&$commands) {
            $commands[] = $process->command;
            $cmd = $process->command;
            $out = $cmd[array_search('--out', $cmd, true) + 1];
            $runId = $cmd[array_search('--run-id', $cmd, true) + 1];
            File::copyDirectory(self::harnessPath('tests/fixtures/run/port_scan'), $out);

            return Process::result(output: json_encode(['run_id' => $runId, 'run_dir' => $out, 'status' => 'completed']));
        });

        $this->actingAs($userA);
        $registryA = app(ToolRegistry::class);
        $progressA = app(Progress::class);
        $registryA->get('run_investigation')->execute(['skill' => 'port_scan', 'target' => 'lab-web-01', 'objective' => 'check A']);

        $this->app->forgetScopedInstances();
        $this->actingAs($userB);
        $registryB = app(ToolRegistry::class);
        $progressB = app(Progress::class);
        $registryB->get('run_investigation')->execute(['skill' => 'port_scan', 'target' => 'lab-web-01', 'objective' => 'check B']);

        $this->assertNotSame($registryA, $registryB);
        $this->assertNotSame($progressA, $progressB);
        $this->assertCount(2, $commands);
        $this->assertContains('qwen3:8b', $commands[0]);
        $this->assertNotContains('--allow-remote-egress', $commands[0]);
        $this->assertContains('vendor/model-x', $commands[1]);
        $this->assertContains('--allow-remote-egress', $commands[1]);
    }

    public function test_allow_remote_egress_parity_across_ipv4_ipv6_loopback_and_remote_urls(): void
    {
        $this->assertFalse(LlmProfiles::isRemoteUrl('http://127.0.0.1:11434/v1'));
        $this->assertFalse(LlmProfiles::isRemoteUrl('http://localhost:11434/v1'));
        $this->assertFalse(LlmProfiles::isRemoteUrl('http://[::1]:11434/v1'));
        $this->assertTrue(LlmProfiles::isRemoteUrl('https://gateway.example.test/v1'));

        config(['agent.harness.planner' => 'llm']);
        $user = User::factory()->create(['llm_profile' => 'ollama']);

        foreach (['http://127.0.0.1:11434/v1', 'http://localhost:11434/v1', 'http://[::1]:11434/v1'] as $localUrl) {
            config(['agent.llm_profiles.ollama.base_url' => $localUrl]);
            $this->app->forgetScopedInstances();
            $this->actingAs($user);

            Process::fake(function (PendingProcess $process) {
                $cmd = $process->command;
                $out = $cmd[array_search('--out', $cmd, true) + 1];
                $runId = $cmd[array_search('--run-id', $cmd, true) + 1];
                File::copyDirectory(self::harnessPath('tests/fixtures/run/port_scan'), $out);

                return Process::result(output: json_encode(['run_id' => $runId, 'run_dir' => $out, 'status' => 'completed']));
            });

            HarnessRunner::fromConfig()->run('port_scan', 'check local', 'lab-web-01');
            Process::assertRan(fn (PendingProcess $p) => in_array('--endpoint', $p->command, true)
                && in_array($localUrl, $p->command, true)
                && ! in_array('--allow-remote-egress', $p->command, true));

            $alert = SecurityAlert::create([
                'user_id' => $user->id,
                'alert_id' => 'siem-local-'.md5($localUrl),
                'siem_source' => 'aegis-siem',
                'rule_id' => 'SIEM-1',
                'rule_name' => 'Local alert',
                'siem_severity' => 'low',
                'host_alias' => 'lab-web-01',
                'pipeline_status' => 'queued',
                'detected_at' => '2026-12-13T08:15:22Z',
                'inbound_payload' => ['alert_id' => 'siem-local-'.md5($localUrl)],
            ]);

            Process::fake([
                '*' => Process::result(output: json_encode([
                    'schema_version' => '1.0',
                    'alert_id' => $alert->alert_id,
                    'pipeline_status' => 'awaiting_review',
                    'investigation' => ['disposition' => 'false_positive', 'run_id' => 'run-local-1'],
                    'escalation' => ['triggered' => false, 'governance_mode' => 'not_triggered', 'proposed_actions' => []],
                ])),
            ]);

            (new ProcessSecurityAlertJob($alert->id))->handle();
            Process::assertRan(fn (PendingProcess $p) => in_array('investigate-alert', $p->command, true)
                && in_array($localUrl, $p->command, true)
                && ! in_array('--allow-remote-egress', $p->command, true));
        }

        // Remote profile adds --allow-remote-egress in both HarnessRunner and ProcessSecurityAlertJob.
        $remoteUser = User::factory()->create(['llm_profile' => 'byok']);
        $this->app->forgetScopedInstances();
        $this->actingAs($remoteUser);

        Process::fake(function (PendingProcess $process) {
            $cmd = $process->command;
            $out = $cmd[array_search('--out', $cmd, true) + 1];
            $runId = $cmd[array_search('--run-id', $cmd, true) + 1];
            File::copyDirectory(self::harnessPath('tests/fixtures/run/port_scan'), $out);

            return Process::result(output: json_encode(['run_id' => $runId, 'run_dir' => $out, 'status' => 'completed']));
        });

        HarnessRunner::fromConfig()->run('port_scan', 'check remote', 'lab-web-01');
        Process::assertRan(fn (PendingProcess $p) => in_array('https://gateway.example.test/v1', $p->command, true)
            && in_array('--allow-remote-egress', $p->command, true));
    }
}
