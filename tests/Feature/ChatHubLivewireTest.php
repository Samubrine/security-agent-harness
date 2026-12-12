<?php

namespace Tests\Feature;

use App\Livewire\Hub\ChatBox;
use App\Livewire\Hub\ChatSidebar;
use App\Livewire\Hub\CodePanel;
use App\Livewire\Hub\Workspace;
use App\Models\ChatMessage;
use App\Models\ChatSession;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Livewire\Livewire;
use Tests\Feature\Concerns\FakesChatModels;
use Tests\TestCase;

class ChatHubLivewireTest extends TestCase
{
    use FakesChatModels;
    use RefreshDatabase;

    private User $user;

    protected function setUp(): void
    {
        parent::setUp();
        $this->configureChatModels();
        $this->user = User::factory()->create();
    }

    public function test_guests_are_redirected_to_login(): void
    {
        $this->get('/workspace')->assertRedirect(route('login'));
    }

    public function test_the_workspace_shows_the_three_components_in_a_split_panel(): void
    {
        $this->actingAs($this->user)->get('/workspace')
            ->assertOk()
            ->assertSeeLivewire(Workspace::class)
            ->assertSeeLivewire(ChatSidebar::class)
            ->assertSeeLivewire(ChatBox::class)
            ->assertSeeLivewire(CodePanel::class)
            ->assertSee('hub-left', false)
            ->assertSee('hub-right', false);
    }

    public function test_a_refresh_opens_the_session_in_the_url_with_its_history(): void
    {
        $older = $this->sessionWithMessages(['Older question', 'Older answer']);
        $this->travel(1)->minutes();
        $this->sessionWithMessages(['Newer question', 'Newer answer']);

        $this->actingAs($this->user)->get('/workspace?session='.$older->id)
            ->assertOk()
            ->assertSeeInOrder(['Older question', 'Older answer'])
            ->assertDontSee('Newer answer');

        // Without one in the URL the most recent conversation is opened.
        $this->get('/workspace')->assertSee('Newer answer');
    }

    public function test_opening_another_users_session_is_not_found(): void
    {
        $theirs = ChatSession::factory()->create(['title' => 'Private matter']);
        $this->actingAs($this->user);

        $this->get('/workspace?session='.$theirs->id)->assertNotFound();
        $this->get('/workspace?session=abc')->assertNotFound();
        Livewire::test(ChatSidebar::class)->call('select', $theirs->id)->assertStatus(404);
        Livewire::test(ChatBox::class)->dispatch('session-selected', sessionId: $theirs->id)->assertStatus(404);
        Livewire::test(CodePanel::class)->dispatch('session-selected', sessionId: $theirs->id)->assertStatus(404);
    }

    public function test_the_session_id_cannot_be_changed_from_the_browser(): void
    {
        $theirs = ChatSession::factory()->create();
        $this->actingAs($this->user);

        $this->expectExceptionMessage('Cannot update locked property: [sessionId]');

        Livewire::test(ChatBox::class)->set('sessionId', $theirs->id);
    }

    public function test_the_sidebar_lists_only_my_sessions_with_their_message_counts(): void
    {
        $this->sessionWithMessages(['One', 'Two'], 'My investigation');
        ChatSession::factory()->create(['title' => 'Someone elses investigation']);

        Livewire::actingAs($this->user)->test(ChatSidebar::class)
            ->assertSee('My investigation')
            ->assertSee('2 messages')
            ->assertDontSee('Someone elses investigation');
    }

    public function test_the_sidebar_query_count_does_not_grow_with_the_number_of_sessions(): void
    {
        $this->actingAs($this->user);
        $this->sessionWithMessages(['a', 'b']);
        $few = $this->queriesToRender(ChatSidebar::class);
        for ($i = 0; $i < 8; $i++) {
            $this->sessionWithMessages(['a', 'b']);
        }

        $this->assertSame($few, $this->queriesToRender(ChatSidebar::class));
    }

    public function test_a_new_chat_is_created_and_announced_to_the_other_components(): void
    {
        $component = Livewire::actingAs($this->user)->test(ChatSidebar::class)->call('newChat');

        $session = $this->user->chatSessions()->sole();
        $component->assertDispatched('session-selected', sessionId: $session->id)->assertSet('activeId', $session->id);
    }

    public function test_selecting_a_session_announces_it_and_the_chat_box_shows_it(): void
    {
        $session = $this->sessionWithMessages(['Selected question', 'Selected answer']);
        $this->actingAs($this->user);

        Livewire::test(ChatSidebar::class)->call('select', $session->id)
            ->assertDispatched('session-selected', sessionId: $session->id);
        Livewire::test(ChatBox::class)->dispatch('session-selected', sessionId: $session->id)
            ->assertSet('sessionId', $session->id)
            ->assertSeeInOrder(['Selected question', 'Selected answer']);
    }

    public function test_sending_saves_the_prompt_then_the_reply_clears_the_input_and_notifies(): void
    {
        $session = $this->sessionWithMessages([]);
        Http::fake(['localhost:11434/*' => Http::response($this->ollamaStream(['SSH uses ', 'port 22.']))]);

        $component = Livewire::actingAs($this->user)->test(ChatBox::class, ['sessionId' => $session->id])
            ->set('prompt', 'Which port is SSH?');
        $this->capturingStream(fn () => $component->call('send'));

        $component->assertHasNoErrors()
            ->assertSet('prompt', '')
            ->assertDispatched('chat-updated', sessionId: $session->id)
            ->assertSee('SSH uses port 22.');

        $this->assertSame(
            [['user', 'Which port is SSH?', 1, 40], ['assistant', 'SSH uses port 22.', 2, 12]],
            $session->chatMessages()->orderBy('sequence_number')->get()
                ->map(fn (ChatMessage $m) => [$m->role, $m->content, $m->sequence_number, $m->token_count])->all(),
        );
    }

    public function test_sending_without_an_open_session_starts_one(): void
    {
        Http::fake(['localhost:11434/*' => Http::response($this->ollamaStream(['Sure.']))]);

        $component = Livewire::actingAs($this->user)->test(ChatBox::class)->set('prompt', 'Help me');
        $this->capturingStream(fn () => $component->call('send'));

        $session = $this->user->chatSessions()->sole();
        $component->assertSet('sessionId', $session->id)->assertDispatched('chat-updated', sessionId: $session->id);
        $this->assertSame('Help me', $session->title);
    }

    public function test_the_prompt_and_the_answer_are_streamed_to_the_page_escaped(): void
    {
        $session = $this->sessionWithMessages([]);
        Http::fake(['localhost:11434/*' => Http::response($this->ollamaStream(['<b>bold', '</b> done']))]);
        $component = Livewire::actingAs($this->user)->test(ChatBox::class, ['sessionId' => $session->id])
            ->set('prompt', '<i>hi</i>');

        $streamed = $this->capturingStream(fn () => $component->call('send'));

        preg_match_all('/\{"stream":true.*?"endStream":true\}/', $streamed, $matches);
        $chunks = array_map(fn (string $json) => json_decode($json, true)['body'], $matches[0]);
        // Livewire 4 stream chunks also carry id/type/el/ref; only these fields matter here.
        $this->assertEquals(
            ['name' => 'pending-prompt', 'content' => '&lt;i&gt;hi&lt;/i&gt;', 'mode' => 'replace'],
            array_intersect_key($chunks[0], array_flip(['name', 'content', 'mode'])),
        );
        $answer = array_values(array_filter($chunks, fn (array $c) => $c['name'] === 'answer' && $c['content'] !== ''));
        $this->assertSame('&lt;b&gt;bold&lt;/b&gt; done', implode('', array_column($answer, 'content')));
    }

    public function test_a_blank_or_oversized_prompt_is_not_sent(): void
    {
        $component = Livewire::actingAs($this->user)->test(ChatBox::class);

        $component->set('prompt', '   ')->call('send')->assertHasErrors('prompt');
        $component->set('prompt', str_repeat('a', 1001))->call('send')->assertHasErrors('prompt');

        Http::assertNothingSent();
        $this->assertDatabaseCount('chat_sessions', 0);
    }

    public function test_the_counter_updates_live_and_turns_red_over_the_limit(): void
    {
        Livewire::actingAs($this->user)->test(ChatBox::class)
            ->assertSee('1000 characters left')
            ->set('prompt', 'hello')
            ->assertSee('995 characters left')
            ->assertDontSeeHtml('is-over')
            ->set('prompt', str_repeat('a', 1005))
            ->assertSee('-5 characters left')
            ->assertSeeHtml('is-over')
            ->assertHasErrors(['prompt' => 'max'])
            ->set('prompt', 'short')
            ->assertHasNoErrors();
    }

    public function test_the_form_locks_the_button_and_shows_a_spinner_while_waiting(): void
    {
        Livewire::actingAs($this->user)->test(ChatBox::class)
            ->assertSeeHtml('wire:model.live.debounce.150ms="prompt"')
            ->assertSeeHtml('wire:submit="send"')
            ->assertSeeHtml('wire:loading.attr="disabled"')
            ->assertSeeHtml('wire:loading.remove')
            ->assertSeeHtml('hub-spinner')
            ->assertSeeHtml('wire:stream="answer"');
    }

    public function test_a_second_submit_while_the_first_is_answering_is_refused(): void
    {
        $session = $this->sessionWithMessages([]);
        Cache::lock('chat-turn:'.$session->id, 60)->get();

        $component = Livewire::actingAs($this->user)->test(ChatBox::class, ['sessionId' => $session->id])
            ->set('prompt', 'Again');
        $this->capturingStream(fn () => $component->call('send'));

        $component->assertSet('prompt', 'Again')->assertSee('still being answered');

        $this->assertDatabaseCount('chat_messages', 0);
        Http::assertNothingSent();
    }

    public function test_a_model_failure_shows_a_friendly_error_and_keeps_the_saved_prompt(): void
    {
        $session = $this->sessionWithMessages([]);
        Http::fake(['*' => Http::response('boom', 500)]);

        $component = Livewire::actingAs($this->user)->test(ChatBox::class, ['sessionId' => $session->id])
            ->set('prompt', 'Anyone there?');
        $this->capturingStream(fn () => $component->call('send'));

        $component->assertSee('No language model could answer')
            ->assertSee('Anyone there?')
            ->assertDispatched('chat-updated');

        $this->assertDatabaseHas('chat_messages', ['role' => 'user', 'content' => 'Anyone there?']);
    }

    public function test_model_output_is_always_escaped(): void
    {
        $session = $this->sessionWithMessages(['Question', "<img src=x onerror=alert(1)>\n```html\n<script>alert(2)</script>\n```"]);
        $this->actingAs($this->user);

        foreach ([ChatBox::class, CodePanel::class] as $component) {
            Livewire::test($component, ['sessionId' => $session->id])
                ->assertDontSeeHtml('<img src=x')
                ->assertDontSeeHtml('<script>alert(2)')
                ->assertSeeHtml('&lt;script&gt;alert(2)&lt;/script&gt;');
        }
    }

    public function test_the_code_panel_shows_each_fenced_block_with_its_language_newest_first(): void
    {
        $session = $this->sessionWithMessages([
            '```sh'."\n".'not-from-the-model'."\n".'```',
            "Check it:\n```bash\nss -tlnp\n```",
            'Next',
            "Then:\n```python\nprint('ok')\n```",
        ]);

        Livewire::actingAs($this->user)->test(CodePanel::class, ['sessionId' => $session->id])
            ->assertSeeInOrder(['python', 'bash'])
            ->assertSeeHtml('<pre')
            ->assertSeeHtml('language-python')
            ->assertSeeHtml('language-bash')
            ->assertSee('ss -tlnp')
            ->assertDontSee('not-from-the-model');
    }

    public function test_the_code_panel_follows_the_chat(): void
    {
        $session = $this->sessionWithMessages([]);
        $component = Livewire::actingAs($this->user)->test(CodePanel::class)->assertSee('Code from the answers appears here');
        ChatMessage::factory()->create(['chat_session_id' => $session->id, 'role' => 'assistant', 'content' => "```php\necho 1;\n```", 'sequence_number' => 1]);

        $component->dispatch('chat-updated', sessionId: $session->id)->assertSee('echo 1;');
    }

    /**
     * A session of the signed-in test user whose messages alternate user, assistant, user, ...
     *
     * @param  list<string>  $contents
     */
    private function sessionWithMessages(array $contents, string $title = 'Test conversation'): ChatSession
    {
        $session = ChatSession::factory()->create(['user_id' => $this->user->id, 'title' => $title]);
        foreach ($contents as $i => $content) {
            ChatMessage::factory()->create([
                'chat_session_id' => $session->id,
                'role' => $i % 2 === 0 ? 'user' : 'assistant',
                'content' => $content,
                'sequence_number' => $i + 1,
            ]);
        }

        return $session;
    }

    private function capturingStream(callable $action): string
    {
        $output = '';
        ob_start(function (string $buffer) use (&$output) {
            $output .= $buffer;

            return '';
        });
        try {
            $action();
        } finally {
            ob_end_flush();
        }

        return $output;
    }

    private function queriesToRender(string $component): int
    {
        DB::enableQueryLog();
        DB::flushQueryLog();
        Livewire::test($component);

        return count(DB::getQueryLog());
    }
}
