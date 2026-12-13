<?php

namespace Tests\Feature;

use App\Agent\ApprovalLedger;
use App\Agent\Harness\JsonOutput;
use App\Agent\LlmException;
use App\Models\ChatMessage;
use App\Models\ChatSession;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Validator;
use Illuminate\Support\Str;
use Illuminate\Validation\Validator as ValidationValidator;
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

    public function test_approval_ledger_fails_closed_when_user_is_null(): void
    {
        $this->assertNull(auth()->id());

        $ledger = app(ApprovalLedger::class);
        $anonKey = 'approval-ledger:anon:'.hash('sha256', 'version_check|lab-web-01');

        $ledger->grant('version_check', 'lab-web-01', [true]);
        $this->assertFalse(Cache::has($anonKey));
        $this->assertSame([], $ledger->take('version_check', 'lab-web-01'));

        // Even if a legacy anon entry existed in cache, take() must still fail closed.
        Cache::put($anonKey, [true], 60);
        $this->assertSame([], $ledger->take('version_check', 'lab-web-01'));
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

    public function test_resolving_fails_when_a_newer_message_arrives_between_validation_and_claim(): void
    {
        $user = User::factory()->create();
        $session = ChatSession::create([
            'user_id' => $user->id, 'title' => 't', 'session_uuid' => (string) Str::uuid(), 'status' => 'active', 'agent_mode' => 'autonomous_investigation',
        ]);
        $assistant = ChatMessage::create([
            'chat_session_id' => $session->id, 'role' => 'assistant', 'content' => 'q', 'token_count' => 1, 'sequence_number' => 1,
            'pending_action' => ['type' => 'approval', 'skill' => 'version_check', 'target' => 'lab-web-01', 'requests' => [['provider' => 'mcp']]],
        ]);

        // Simulate a concurrent user message inserted after request validation passes, before claim.
        $injected = false;
        Validator::resolver(function ($translator, $data, $rules, $messages, $attributes) use ($session, &$injected) {
            $validator = new ValidationValidator($translator, $data, $rules, $messages, $attributes);
            if (! $injected && array_key_exists('decision', $rules)) {
                $validator->after(function () use ($session, &$injected) {
                    if ($injected) {
                        return;
                    }
                    $injected = true;
                    ChatMessage::create([
                        'chat_session_id' => $session->id,
                        'role' => 'user',
                        'content' => 'concurrent follow-up',
                        'token_count' => 1,
                        'sequence_number' => 2,
                    ]);
                });
            }

            return $validator;
        });

        $this->actingAs($user)
            ->post(route('chat.resolve', [$session->id, $assistant->id]), ['decision' => 'approve'])
            ->assertRedirect(route('chat.show', $session->id).'#latest')
            ->assertSessionHas('error', 'That question is out of date: the conversation has moved on.');

        $this->assertTrue($injected);
        $this->assertArrayNotHasKey('resolved', $assistant->fresh()->pending_action);
        $this->assertSame([], app(ApprovalLedger::class)->take('version_check', 'lab-web-01', $user->id));
    }

    public function test_m9_error_sanitization_and_json_output_parsing(): void
    {
        $sanitized = JsonOutput::sanitize("Error at https://10.1.2.3:8080/internal and [2001:db8::1]:8443 or fe80::1%eth0 in C:\\app\\harness\\cli.py\nTraceback (most recent call last):\n  File \"x.py\"");
        $this->assertStringNotContainsString('10.1.2.3', $sanitized);
        $this->assertStringNotContainsString('2001:db8', $sanitized);
        $this->assertStringNotContainsString('fe80::1', $sanitized);
        $this->assertStringNotContainsString('harness', $sanitized);
        $this->assertStringContainsString('[url]', $sanitized);
        $this->assertStringContainsString('[address]', $sanitized);
        $this->assertStringContainsString('[path]', $sanitized);
        $this->assertStringContainsString('[traceback removed]', $sanitized);

        $parsed = JsonOutput::parseObject("banner {not json}\n".json_encode(['status' => 'ok', 'msg' => '{braces}']));
        $this->assertSame(['status' => 'ok', 'msg' => '{braces}'], $parsed);

        $llmErr = (new LlmException('Failed connecting to http://192.168.1.50:11434/v1: cURL error 28: timed out'))->userMessage();
        $this->assertStringNotContainsString('192.168.1.50', $llmErr);
        $this->assertStringContainsString('[gateway]', $llmErr);
        $this->assertStringContainsString('connection error', $llmErr);

        $llmIpv6AndPath = (new LlmException('Failed connecting to [::1]:11434 or 2001:db8::1 and ::ffff:192.0.2.128 reading /etc/ssl/private/gateway.key and C:\\app\\secrets\\cacert.pem'))->userMessage();
        $this->assertStringNotContainsString('::1', $llmIpv6AndPath);
        $this->assertStringNotContainsString('2001:db8', $llmIpv6AndPath);
        $this->assertStringNotContainsString('192.0.2.128', $llmIpv6AndPath);
        $this->assertStringNotContainsString('/etc/ssl', $llmIpv6AndPath);
        $this->assertStringNotContainsString('cacert.pem', $llmIpv6AndPath);
        $this->assertStringContainsString('[address]', $llmIpv6AndPath);
        $this->assertStringContainsString('[path]', $llmIpv6AndPath);
    }
}
