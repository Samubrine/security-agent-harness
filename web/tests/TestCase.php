<?php

namespace Tests;

use App\Models\InvestigationRun;
use App\Models\User;
use Illuminate\Foundation\Testing\TestCase as BaseTestCase;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Http;

abstract class TestCase extends BaseTestCase
{
    protected string $runsDir;

    protected string $pwnedRange = '';

    protected function setUp(): void
    {
        parent::setUp();

        // Feature tests render views without a Vite build, and never reach the real LLM or NVD.
        $this->withoutVite();
        Http::preventStrayRequests();
        // Password::defaults() checks Have I Been Pwned (AUTHN-03). Tests list a breached password by
        // setting $pwnedRange to that range's "SUFFIX:COUNT" lines; by default nothing is listed.
        Http::fake(['api.pwnedpasswords.com/*' => fn () => Http::response($this->pwnedRange)]);

        $this->runsDir = sys_get_temp_dir().DIRECTORY_SEPARATOR.'aegis-test-runs-'.uniqid();
        File::ensureDirectoryExists($this->runsDir);
        config([
            'agent.llm.base_url' => 'https://llm.test/v1',
            'agent.llm.api_key' => 'sk-test',
            'agent.llm.model' => 'qwen3:14b',
            'agent.llm.tool_mode' => 'auto',
            'agent.nvd.base_url' => 'https://nvd.test/cves/2.0',
            'agent.harness.scope' => self::harnessPath('tests/fixtures/scope/lab_scope.json'),
            'agent.harness.allow_shared_lab_scope_fallback' => true,
            'agent.harness.runs_dir' => $this->runsDir,
            'agent.harness.planner' => 'scripted',
        ]);
    }

    protected function tearDown(): void
    {
        File::deleteDirectory($this->runsDir);
        parent::tearDown();
    }

    /**
     * Absolute path inside the Python harness (the repository's sibling `harness/` directory),
     * which owns the recorded-run and scope fixtures these tests replay.
     */
    protected static function harnessPath(string $path = ''): string
    {
        $root = dirname(__DIR__, 2).DIRECTORY_SEPARATOR.'harness';

        return $path === '' ? $root : $root.DIRECTORY_SEPARATOR.str_replace('/', DIRECTORY_SEPARATOR, $path);
    }

    /**
     * Copy the recorded port-scan run into the test runs directory under a run id.
     */
    protected function seedRecordedRun(string $runId = 'run-20260915T124800-test', ?User $owner = null): string
    {
        File::copyDirectory(self::harnessPath('tests/fixtures/run/port_scan'), $this->runsDir.DIRECTORY_SEPARATOR.$runId);
        if ($owner !== null) {
            // Runs are only visible to their owner (AUTHZ-01, D33).
            InvestigationRun::create(['run_id' => $runId, 'user_id' => $owner->id, 'source' => 'test']);
        }

        return $runId;
    }

    /**
     * An OpenAI-style chat completion response body.
     *
     * @param  list<array{0: string, 1: array<string, mixed>}>  $toolCalls  [name, arguments]
     * @return array<string, mixed>
     */
    protected function llmReply(string $content = '', array $toolCalls = [], int $completionTokens = 50): array
    {
        $message = ['role' => 'assistant', 'content' => $content];
        if ($toolCalls) {
            $message['tool_calls'] = array_map(fn ($c, $i) => [
                'id' => 'call_'.$i,
                'type' => 'function',
                'function' => ['name' => $c[0], 'arguments' => json_encode($c[1])],
            ], $toolCalls, array_keys($toolCalls));
        }

        return [
            'choices' => [['index' => 0, 'message' => $message, 'finish_reason' => $toolCalls ? 'tool_calls' : 'stop']],
            'usage' => ['prompt_tokens' => 900, 'completion_tokens' => $completionTokens],
        ];
    }
}
