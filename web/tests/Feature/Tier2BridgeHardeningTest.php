<?php

namespace Tests\Feature;

use App\Agent\ApprovalLedger;
use App\Agent\Harness\JsonOutput;
use App\Agent\LlmException;
use App\Models\ChatMessage;
use App\Models\ChatSession;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Str;
use Tests\TestCase;

class Tier2BridgeHardeningTest extends TestCase
{
    use RefreshDatabase;

    public function test_approval_ledger_grants_are_per_user_and_consumed_once(): void
    {
        $ledger = app(ApprovalLedger::class);
        $ledger->grant('version_check', 'lab-web-01', [true, true], 1);

        $this->assertSame([], $ledger->take('version_check', 'lab-web-01', 2));
        $this->assertSame([true, true], $ledger->take('version_check', 'lab-web-01', 1));
        $this->assertSame([], $ledger->take('version_check', 'lab-web-01', 1));
    }

    public function test_resolving_a_stale_question_is_refused(): void
    {
        $user = User::factory()->create();
        $session = ChatSession::create([
            'user_id' => $user->id, 'title' => 't', 'session_uuid' => (string) Str::uuid(), 'status' => 'active', 'agent_mode' => 'autonomous_investigation',
        ]);
        $assistant = ChatMessage::create([
            'chat_session_id' => $session->id, 'role' => 'assistant', 'content' => 'q', 'token_count' => 1, 'sequence_number' => 1,
            'pending_action' => ['type' => 'approval', 'skill' => 'version_check', 'target' => 'lab-web-01', 'requests' => [['provider' => 'mcp']]],
        ]);
        ChatMessage::create(['chat_session_id' => $session->id, 'role' => 'user', 'content' => 'later', 'token_count' => 1, 'sequence_number' => 2]);

        $this->actingAs($user)
            ->post(route('chat.resolve', [$session->id, $assistant->id]), ['decision' => 'approve'])
            ->assertSessionHas('error');

        $this->assertArrayNotHasKey('resolved', $assistant->fresh()->pending_action);
        $this->assertSame([], app(ApprovalLedger::class)->take('version_check', 'lab-web-01', $user->id));
    }

    public function test_m9_error_sanitization_and_json_output_parsing(): void
    {
        $sanitized = JsonOutput::sanitize("Error at https://10.1.2.3:8080/internal in C:\\app\\harness\\cli.py\nTraceback (most recent call last):\n  File \"x.py\"");
        $this->assertStringNotContainsString('10.1.2.3', $sanitized);
        $this->assertStringNotContainsString('harness', $sanitized);
        $this->assertStringContainsString('[url]', $sanitized);
        $this->assertStringContainsString('[traceback removed]', $sanitized);

        $parsed = JsonOutput::parseObject("banner {not json}\n".json_encode(['status' => 'ok', 'msg' => '{braces}']));
        $this->assertSame(['status' => 'ok', 'msg' => '{braces}'], $parsed);

        $llmErr = (new LlmException('Failed connecting to http://192.168.1.50:11434/v1: cURL error 28: timed out'))->userMessage();
        $this->assertStringNotContainsString('192.168.1.50', $llmErr);
        $this->assertStringContainsString('[gateway]', $llmErr);
        $this->assertStringContainsString('connection error', $llmErr);
    }
}
