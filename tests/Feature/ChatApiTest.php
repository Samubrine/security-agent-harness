<?php

namespace Tests\Feature;

use App\Models\ChatMessage;
use App\Models\ChatSession;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Laravel\Sanctum\Sanctum;
use Tests\Feature\Concerns\FakesChatModels;
use Tests\TestCase;

class ChatApiTest extends TestCase
{
    use FakesChatModels;
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();
        $this->configureChatModels();
    }

    public function test_login_returns_a_plain_text_token_that_opens_the_api(): void
    {
        $user = User::factory()->create(['email' => 'operator@aegis.test']);
        Http::fake(['localhost:11434/*' => Http::response($this->ollamaReply('Hello.'))]);

        $login = $this->postJson('/api/login', ['email' => 'operator@aegis.test', 'password' => 'password']);

        $login->assertOk()->assertJsonPath('status', 'success')->assertJsonPath('data.token_type', 'Bearer');
        $token = $login->json('data.token');
        $this->assertStringContainsString('|', $token);
        $this->assertSame(1, $user->tokens()->count());
        $this->withToken($token)->postJson('/api/chat-ai', ['prompt' => 'Hi'])->assertOk();
    }

    public function test_login_rejects_a_wrong_password_without_issuing_a_token(): void
    {
        $user = User::factory()->create(['email' => 'operator@aegis.test']);

        $this->postJson('/api/login', ['email' => 'operator@aegis.test', 'password' => 'nope'])
            ->assertUnauthorized()
            ->assertJsonPath('status', 'error');

        $this->assertSame(0, $user->tokens()->count());
    }

    public function test_login_validates_its_input(): void
    {
        $this->postJson('/api/login', [])->assertUnprocessable()->assertJsonValidationErrors(['email', 'password']);
    }

    public function test_login_is_rate_limited(): void
    {
        for ($i = 0; $i < 6; $i++) {
            $this->postJson('/api/login', ['email' => 'x@aegis.test', 'password' => 'nope']);
        }

        $this->postJson('/api/login', ['email' => 'x@aegis.test', 'password' => 'nope'])->assertTooManyRequests();
    }

    public function test_chat_requires_a_token(): void
    {
        $this->postJson('/api/chat-ai', ['prompt' => 'Hi'])->assertUnauthorized();
        $this->postJson('/api/chat-ai/stream', ['prompt' => 'Hi'])->assertUnauthorized();
        // A client that forgets the Accept header still gets 401 JSON, not a login redirect.
        $this->post('/api/chat-ai', ['prompt' => 'Hi'])->assertUnauthorized()->assertJsonStructure(['message']);

        $this->assertDatabaseCount('chat_messages', 0);
    }

    public function test_an_empty_prompt_is_rejected(): void
    {
        Sanctum::actingAs(User::factory()->create());

        $this->postJson('/api/chat-ai', ['prompt' => ''])->assertUnprocessable()->assertJsonValidationErrors('prompt');
        $this->postJson('/api/chat-ai', [])->assertUnprocessable()->assertJsonValidationErrors('prompt');
        $this->postJson('/api/chat-ai', ['prompt' => ['array']])->assertUnprocessable()->assertJsonValidationErrors('prompt');
        $this->assertDatabaseCount('chat_sessions', 0);
    }

    public function test_a_prompt_over_1000_characters_is_rejected_and_1000_is_accepted(): void
    {
        Sanctum::actingAs(User::factory()->create());
        Http::fake(['localhost:11434/*' => Http::response($this->ollamaReply('Fine.'))]);

        $this->postJson('/api/chat-ai', ['prompt' => str_repeat('a', 1001)])
            ->assertUnprocessable()
            ->assertJsonValidationErrors('prompt');
        Http::assertNothingSent();

        $this->postJson('/api/chat-ai', ['prompt' => str_repeat('a', 1000)])->assertOk();
    }

    public function test_a_prompt_is_answered_by_ollama_returned_as_a_resource_and_saved(): void
    {
        $user = User::factory()->create();
        Sanctum::actingAs($user);
        Http::fake(['localhost:11434/*' => Http::response($this->ollamaReply('Port 22 is SSH.', 40, 12))]);

        $response = $this->postJson('/api/chat-ai', ['prompt' => 'What is port 22?']);

        $session = ChatSession::sole();
        $response->assertOk()
            ->assertJsonStructure(['status', 'data' => ['session_id', 'model_used', 'prompt', 'ai_response', 'timestamp']])
            ->assertJsonPath('status', 'success')
            ->assertJsonPath('data.session_id', $session->id)
            ->assertJsonPath('data.model_used', 'qwen3:14b')
            ->assertJsonPath('data.prompt', 'What is port 22?')
            ->assertJsonPath('data.ai_response', 'Port 22 is SSH.');
        $this->assertSame(['session_id', 'model_used', 'prompt', 'ai_response', 'timestamp'], array_keys($response->json('data')));
        $this->assertSame($user->id, $session->user_id);
        $this->assertSame('What is port 22?', $session->title);

        [$prompt, $answer] = $session->chatMessages()->orderBy('sequence_number')->get()->all();
        $this->assertSame(['user', 'What is port 22?', 1, 40, null], [$prompt->role, $prompt->content, $prompt->sequence_number, $prompt->token_count, $prompt->model_used]);
        $this->assertSame(['assistant', 'Port 22 is SSH.', 2, 12, 'qwen3:14b'], [$answer->role, $answer->content, $answer->sequence_number, $answer->token_count, $answer->model_used]);

        Http::assertSent(fn (Request $request) => $request->url() === 'http://localhost:11434/api/chat'
            && $request['model'] === 'qwen3:14b'
            && $request['stream'] === false
            && $request['messages'][0] === ['role' => 'system', 'content' => config('llm.system_prompt')]
            && $request['messages'][1] === ['role' => 'user', 'content' => 'What is port 22?']);
    }

    public function test_the_system_prompt_gives_the_model_the_aegis_security_role(): void
    {
        $this->assertStringContainsString('AEGIS', (string) config('llm.system_prompt'));
        $this->assertStringContainsStringIgnoringCase('security', (string) config('llm.system_prompt'));
    }

    public function test_a_follow_up_in_the_same_session_sends_the_history_and_continues_the_order(): void
    {
        $user = User::factory()->create();
        Sanctum::actingAs($user);
        Http::fake(['localhost:11434/*' => Http::sequence()
            ->push($this->ollamaReply('First answer.'))
            ->push($this->ollamaReply('Second answer.'))]);

        $sessionId = $this->postJson('/api/chat-ai', ['prompt' => 'First'])->json('data.session_id');
        $this->postJson('/api/chat-ai', ['prompt' => 'Second', 'session_id' => $sessionId])
            ->assertOk()
            ->assertJsonPath('data.session_id', $sessionId);

        $this->assertSame(
            [[1, 'First'], [2, 'First answer.'], [3, 'Second'], [4, 'Second answer.']],
            ChatMessage::orderBy('sequence_number')->get()->map(fn (ChatMessage $m) => [$m->sequence_number, $m->content])->all(),
        );
        $sent = Http::recorded()->last()[0]['messages'];
        $this->assertSame(['system', 'user', 'assistant', 'user'], array_column($sent, 'role'));
    }

    public function test_another_users_session_cannot_be_written_to(): void
    {
        $theirs = ChatSession::factory()->create();
        Sanctum::actingAs(User::factory()->create());

        $this->postJson('/api/chat-ai', ['prompt' => 'Hi', 'session_id' => $theirs->id])->assertNotFound();

        $this->assertDatabaseCount('chat_messages', 0);
    }

    public function test_hidden_model_thinking_is_not_returned_or_stored_as_the_answer(): void
    {
        Sanctum::actingAs(User::factory()->create());
        Http::fake(['localhost:11434/*' => Http::response($this->ollamaReply("<think>secret plan</think>\nThe answer."))]);

        $this->postJson('/api/chat-ai', ['prompt' => 'Hi'])->assertJsonPath('data.ai_response', 'The answer.');

        $answer = ChatMessage::where('role', 'assistant')->sole();
        $this->assertSame('The answer.', $answer->content);
        $this->assertSame('secret plan', $answer->reasoning);
    }

    public function test_it_falls_back_to_senopati_when_ollama_is_down(): void
    {
        Sanctum::actingAs(User::factory()->create());
        Log::spy();
        Http::fake([
            'localhost:11434/*' => Http::failedConnection(),
            'senopati.test/*' => Http::response($this->llmReply('Answer from Senopati.', [], 20)),
        ]);

        $this->postJson('/api/chat-ai', ['prompt' => 'Hi'])
            ->assertOk()
            ->assertJsonPath('data.model_used', 'senopati-model')
            ->assertJsonPath('data.ai_response', 'Answer from Senopati.');

        $this->assertDatabaseHas('chat_messages', ['role' => 'assistant', 'model_used' => 'senopati-model', 'token_count' => 20]);
        $this->assertDatabaseHas('chat_messages', ['role' => 'user', 'token_count' => 900]);
        Http::assertSent(fn (Request $request) => $request->url() === 'https://senopati.test/v1/chat/completions'
            && $request->hasHeader('Authorization', 'Bearer sk-senopati'));
        Log::shouldHaveReceived('warning')->once();
    }

    public function test_senopati_is_retried_up_to_three_times(): void
    {
        Sanctum::actingAs(User::factory()->create());
        Log::spy();
        Http::fake([
            'localhost:11434/*' => Http::response('boom', 500),
            'senopati.test/*' => Http::sequence()
                ->push('busy', 503)
                ->push('busy', 429)
                ->push('busy', 502)
                ->push($this->llmReply('Fourth time lucky.')),
        ]);

        $this->postJson('/api/chat-ai', ['prompt' => 'Hi'])->assertOk()->assertJsonPath('data.ai_response', 'Fourth time lucky.');

        Http::assertSentCount(5);
        Log::shouldHaveReceived('warning')->times(4);
    }

    public function test_when_every_model_fails_the_client_gets_a_friendly_error_and_the_prompt_is_kept(): void
    {
        Sanctum::actingAs(User::factory()->create());
        Http::fake([
            'localhost:11434/*' => Http::failedConnection(),
            'senopati.test/*' => Http::response('secret upstream detail', 500),
        ]);

        $response = $this->postJson('/api/chat-ai', ['prompt' => 'Hi']);

        $response->assertStatus(503)->assertJsonPath('status', 'error')->assertJsonStructure(['message', 'data' => ['session_id']]);
        $this->assertStringNotContainsString('secret upstream detail', $response->getContent());
        Http::assertSentCount(5);
        $this->assertDatabaseHas('chat_messages', ['role' => 'user', 'content' => 'Hi', 'sequence_number' => 1]);
        $this->assertDatabaseMissing('chat_messages', ['role' => 'assistant']);
    }

    public function test_an_empty_model_answer_counts_as_a_failure(): void
    {
        Sanctum::actingAs(User::factory()->create());
        Http::fake([
            'localhost:11434/*' => Http::response($this->ollamaReply('')),
            'senopati.test/*' => Http::response($this->llmReply('Real answer.')),
        ]);

        $this->postJson('/api/chat-ai', ['prompt' => 'Hi'])->assertJsonPath('data.ai_response', 'Real answer.');
    }

    public function test_a_second_request_for_a_busy_session_is_refused(): void
    {
        $user = User::factory()->create();
        Sanctum::actingAs($user);
        $session = ChatSession::factory()->create(['user_id' => $user->id]);
        Cache::lock('chat-turn:'.$session->id, 60)->get();

        $this->postJson('/api/chat-ai', ['prompt' => 'Hi', 'session_id' => $session->id])->assertConflict();

        $this->assertDatabaseCount('chat_messages', 0);
        Http::assertNothingSent();
    }

    public function test_the_stream_endpoint_sends_server_sent_events_and_saves_the_answer(): void
    {
        Sanctum::actingAs(User::factory()->create());
        Http::fake(['localhost:11434/*' => Http::response($this->ollamaStream(['<think>hm</think>', 'Hello ', 'there.']))]);

        $response = $this->postJson('/api/chat-ai/stream', ['prompt' => 'Hi']);

        $response->assertOk();
        $this->assertStringStartsWith('text/event-stream', $response->headers->get('Content-Type'));
        $events = $this->events($response->streamedContent());
        $this->assertSame(['token', 'token', 'done'], array_column($events, 'event'));
        $this->assertSame('Hello there.', $events[0]['data']['text'].$events[1]['data']['text']);
        $this->assertSame('Hello there.', $events[2]['data']['data']['ai_response']);
        $this->assertSame('success', $events[2]['data']['status']);
        $this->assertDatabaseHas('chat_messages', ['role' => 'assistant', 'content' => 'Hello there.', 'model_used' => 'qwen3:14b']);
        Http::assertSent(fn (Request $request) => $request['stream'] === true);
    }

    public function test_a_stream_that_breaks_halfway_restarts_with_the_fallback_answer(): void
    {
        Sanctum::actingAs(User::factory()->create());
        Http::fake([
            'localhost:11434/*' => Http::response($this->ollamaStream(['Half an'], finished: false)),
            'senopati.test/*' => Http::response($this->llmReply('Whole answer.')),
        ]);

        $events = $this->events($this->postJson('/api/chat-ai/stream', ['prompt' => 'Hi'])->streamedContent());

        $this->assertSame(['token', 'reset', 'token', 'done'], array_column($events, 'event'));
        $this->assertSame('Whole answer.', $events[2]['data']['text']);
        $this->assertDatabaseHas('chat_messages', ['role' => 'assistant', 'content' => 'Whole answer.']);
        $this->assertDatabaseMissing('chat_messages', ['content' => 'Half an']);
    }

    public function test_the_stream_reports_a_friendly_error_event_when_every_model_fails(): void
    {
        Sanctum::actingAs(User::factory()->create());
        Http::fake(['*' => Http::response('boom', 500)]);

        $events = $this->events($this->postJson('/api/chat-ai/stream', ['prompt' => 'Hi'])->streamedContent());

        $this->assertSame(['error'], array_column($events, 'event'));
        $this->assertSame('error', $events[0]['data']['status']);
    }

    /**
     * @return list<array{event: string, data: array<string, mixed>}>
     */
    private function events(string $body): array
    {
        preg_match_all('/^event: (\w+)\ndata: (.*)\n\n/m', $body, $matches, PREG_SET_ORDER);

        return array_map(fn (array $m) => ['event' => $m[1], 'data' => json_decode($m[2], true)], $matches);
    }
}
