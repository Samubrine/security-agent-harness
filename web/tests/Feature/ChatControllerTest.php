<?php

namespace Tests\Feature;

use App\Models\ChatMessage;
use App\Models\ChatSession;
use App\Models\KnowledgeSource;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Http;
use Tests\TestCase;

class ChatControllerTest extends TestCase
{
    use RefreshDatabase;

    public function test_chat_index_opens_a_new_chat_greeting_the_user(): void
    {
        $user = User::factory()->create(['name' => 'Fayza Humam']);
        ChatSession::factory()->create(['user_id' => $user->id, 'title' => 'Earlier web server check']);

        $this->actingAs($user)->get(route('chat.index'))
            ->assertOk()
            ->assertSee('Hello, Fayza')
            ->assertSee('action="'.route('chat.store').'"', false)
            ->assertSee('name="agent_mode"', false)
            ->assertSee('Earlier web server check')
            ->assertSee('New chat')
            ->assertDontSee('Is your lab safe?');
    }

    public function test_chat_index_greets_a_user_with_no_chats_yet(): void
    {
        $user = User::factory()->create(['name' => 'Adi']);

        $this->actingAs($user)->get(route('chat.index'))
            ->assertOk()
            ->assertSee('Hello, Adi')
            ->assertSee('No chats yet');
    }

    public function test_chat_show_lists_own_chats_in_the_sidebar_and_marks_the_open_one(): void
    {
        $user = User::factory()->create();
        $open = ChatSession::factory()->create(['user_id' => $user->id, 'title' => 'Open chat']);
        ChatSession::factory()->create(['user_id' => $user->id, 'title' => 'Other chat']);
        ChatSession::factory()->create(['title' => 'Someone else chat']);

        $this->actingAs($user)->get(route('chat.show', $open->id))
            ->assertOk()
            ->assertSee('Other chat')
            ->assertDontSee('Someone else chat')
            ->assertSee('class="sidebar-item active" href="'.route('chat.show', $open->id).'"', false)
            ->assertDontSee('Hello,');
    }

    public function test_first_message_starts_a_chat_titled_from_it_and_runs_the_agent(): void
    {
        $user = User::factory()->create();
        Http::fake(['llm.test/*' => Http::response($this->llmReply('lab-web-01 exposes SSH and HTTP.'))]);
        $question = 'Is lab-web-01 safe? Check it and explain the most serious risks, in detail please.';

        $response = $this->actingAs($user)->post(route('chat.store'), [
            'content' => $question,
            'agent_mode' => 'triage_and_containment',
        ]);

        $session = ChatSession::whereBelongsTo($user)->sole();
        $response->assertRedirect(route('chat.show', $session->id).'#latest');
        $this->assertSame('triage_and_containment', $session->agent_mode);
        $this->assertStringStartsWith('Is lab-web-01 safe?', $session->title);
        $this->assertLessThanOrEqual(60, mb_strlen($session->title));
        $this->assertDatabaseHas('chat_messages', ['chat_session_id' => $session->id, 'role' => 'user', 'content' => $question]);
        $this->assertDatabaseHas('chat_messages', ['chat_session_id' => $session->id, 'role' => 'assistant', 'content' => 'lab-web-01 exposes SSH and HTTP.']);
    }

    public function test_starting_a_chat_needs_a_message(): void
    {
        $user = User::factory()->create();

        $this->actingAs($user)->post(route('chat.store'), ['content' => '', 'agent_mode' => 'autonomous_investigation'])
            ->assertSessionHasErrors('content');
        $this->assertDatabaseCount('chat_sessions', 0);
    }

    public function test_chat_show_has_no_query_inspector(): void
    {
        $user = User::factory()->create();
        $session = ChatSession::factory()->create(['user_id' => $user->id]);

        $this->actingAs($user)->get(route('chat.show', ['id' => $session->id, 'mode' => 'lazy']))
            ->assertOk()
            ->assertDontSee('Query inspector')
            ->assertDontSee('N+1');
    }

    public function test_top_nav_shows_agent_status_instead_of_a_status_bar(): void
    {
        $user = User::factory()->create();
        config(['agent.llm.model' => 'test-model:7b']);

        $this->actingAs($user)->get(route('chat.index'))
            ->assertOk()
            ->assertDontSee('class="statusbar"', false)
            ->assertSee('class="agent-pill"', false)
            ->assertSee('id="agent-status"', false)
            ->assertSee('test-model:7b');
    }

    public function test_suggestions_appear_only_while_the_conversation_is_empty(): void
    {
        $user = User::factory()->create();
        $session = ChatSession::factory()->create(['user_id' => $user->id]);

        $this->actingAs($user)->get(route('chat.show', $session->id))
            ->assertOk()
            ->assertSee('Suggested questions');

        ChatMessage::create(['chat_session_id' => $session->id, 'role' => 'user', 'content' => 'Scan the web server.', 'token_count' => 4, 'sequence_number' => 1]);

        $this->actingAs($user)->get(route('chat.show', $session->id))
            ->assertOk()
            ->assertDontSee('Suggested questions');
    }

    public function test_agent_progress_renders_in_the_conversation_not_the_composer(): void
    {
        $user = User::factory()->create();
        $session = ChatSession::factory()->create(['user_id' => $user->id]);

        $html = $this->actingAs($user)->get(route('chat.show', $session->id))->assertOk()->getContent();

        $composer = substr($html, strpos($html, '<section class="composer"'));
        $this->assertStringNotContainsString('live-steps', $composer);
        $this->assertStringContainsString('live-steps', substr($html, 0, strpos($html, '<section class="composer"')));
    }

    public function test_sending_a_message_runs_the_agent_and_logs_its_tool_calls(): void
    {
        $user = User::factory()->create();
        $session = ChatSession::factory()->create(['user_id' => $user->id]);
        Http::fake([
            'nvd.test/*' => Http::response(['vulnerabilities' => [['cve' => [
                'id' => 'CVE-2021-41773',
                'descriptions' => [['lang' => 'en', 'value' => 'Path traversal in Apache HTTP Server 2.4.49.']],
                'metrics' => ['cvssMetricV31' => [['type' => 'Primary', 'cvssData' => ['baseScore' => 7.5, 'baseSeverity' => 'HIGH']]]],
            ]]]]),
            'llm.test/*' => Http::sequence()
                ->push($this->llmReply('', [['lookup_cve', ['cve_id' => 'CVE-2021-41773']]]))
                ->push($this->llmReply('CVE-2021-41773 is a **path traversal** bug (CVSS 7.5).')),
        ]);

        $response = $this->actingAs($user)->post(route('chat.message', $session->id), [
            'content' => 'Explain CVE-2021-41773',
        ]);

        $response->assertRedirect(route('chat.show', $session->id).'#latest');
        $this->assertDatabaseHas('chat_messages', ['chat_session_id' => $session->id, 'role' => 'user', 'content' => 'Explain CVE-2021-41773']);
        $this->assertDatabaseHas('chat_messages', ['chat_session_id' => $session->id, 'role' => 'assistant', 'content' => 'CVE-2021-41773 is a **path traversal** bug (CVSS 7.5).']);
        $this->assertDatabaseHas('tool_execution_logs', ['tool_name' => 'lookup_cve', 'status' => 'success', 'loggable_type' => KnowledgeSource::class]);

        // The answer is rendered as Markdown and the tool call is shown with its real fields.
        $this->actingAs($user)->get(route('chat.show', $session->id))
            ->assertOk()
            ->assertSee('<strong>path traversal</strong>', false)
            ->assertSee('NVD CVE Database')
            ->assertSee('CVSS 7.5');
    }

    public function test_agent_answers_cannot_inject_html(): void
    {
        $user = User::factory()->create();
        $session = ChatSession::factory()->create(['user_id' => $user->id]);
        Http::fake(['llm.test/*' => Http::response($this->llmReply('<script>alert(1)</script> [x](javascript:alert(1))'))]);

        $this->actingAs($user)->post(route('chat.message', $session->id), ['content' => 'hi']);

        $this->actingAs($user)->get(route('chat.show', $session->id))
            ->assertOk()
            ->assertDontSee('<script>alert(1)</script>', false)
            ->assertDontSee('href="javascript:', false);
    }

    public function test_users_cannot_see_or_post_to_each_others_sessions(): void
    {
        $owner = User::factory()->create();
        $intruder = User::factory()->create();
        $session = ChatSession::factory()->create(['user_id' => $owner->id, 'title' => 'Owner only investigation']);

        $this->actingAs($intruder)->get(route('chat.show', $session->id))->assertNotFound();
        $this->actingAs($intruder)->post(route('chat.message', $session->id), ['content' => 'hello'])->assertNotFound();
        $this->actingAs($intruder)->get(route('chat.index'))->assertDontSee('Owner only investigation');
        $this->assertDatabaseMissing('chat_messages', ['content' => 'hello']);
    }
}
