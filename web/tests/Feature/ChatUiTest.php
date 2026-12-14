<?php

namespace Tests\Feature;

use App\Models\ChatMessage;
use App\Models\ChatSession;
use App\Models\SecurityAlert;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

/** How the chat shows an answer the AI server could not give. */
class ChatUiTest extends TestCase
{
    use RefreshDatabase;

    private function failedChat(string $error): array
    {
        $user = User::factory()->create();
        $session = ChatSession::factory()->create(['user_id' => $user->id]);
        ChatMessage::create(['chat_session_id' => $session->id, 'role' => 'user', 'content' => 'Scan the web server.', 'token_count' => 4, 'sequence_number' => 1]);
        ChatMessage::create(['chat_session_id' => $session->id, 'role' => 'assistant', 'token_count' => 40, 'sequence_number' => 2,
            'content' => "⚠️ **The language model could not be reached.**\n\n".$error]);

        return [$user, $session];
    }

    public function test_a_gateway_timeout_is_explained_without_raw_html_and_can_be_sent_again(): void
    {
        [$user, $session] = $this->failedChat("The LLM gateway returned HTTP 504: <html>\r\n<head><title>504 Gateway Time-out</title></head><body><center><h1>504 Gateway Time-out</h1></center></body></html>");

        $this->actingAs($user)->get(route('chat.show', $session->id))
            ->assertOk()
            ->assertSee('Server AI tidak bisa dihubungi (HTTP 504)')
            ->assertSee('Server AI tidak menjawab tepat waktu.')
            ->assertSee('Kirim ulang')
            ->assertSee('resend(', false)
            ->assertSee('504 Gateway Time-out')          // the text of the gateway page, folded away
            ->assertDontSee('&lt;title&gt;', false)       // but not its tags
            ->assertDontSee('40 token');
    }

    public function test_a_rejected_api_key_points_at_the_setting(): void
    {
        [$user, $session] = $this->failedChat('The LLM gateway rejected the API key (HTTP 401). Check LLM_API_KEY in .env.');

        $this->actingAs($user)->get(route('chat.show', $session->id))
            ->assertSee('Server AI menolak API key.');
    }

    public function test_new_chat_is_in_indonesian_with_general_suggestions(): void
    {
        $html = $this->actingAs(User::factory()->create(['name' => 'Fayza Humam']))->get(route('chat.index'))
            ->assertOk()
            ->assertSee('Halo, Fayza')
            ->assertSee('Investigasi otomatis')
            ->assertSee('Cara asisten bekerja')
            ->assertSee('Apakah serverku aman?')
            ->getContent();

        // Suggestions name no host, so they fit any owner's servers.
        $this->assertStringNotContainsString('lab-web-01', $html);
    }

    public function test_a_question_from_an_alert_opens_a_chat_that_sends_it_with_context(): void
    {
        $user = User::factory()->create();

        $this->actingAs($user)->post(route('chat.ask'), ['tanya' => 'Kenapa ini berbahaya?', 'konteks' => 'Tentang alert X di lab.', 'mode' => 'guided_secops_copilot'])
            ->assertRedirect(route('chat.index'));
        $this->actingAs($user)->get(route('chat.index'))
            ->assertOk()
            ->assertSee('data-autosend', false)
            ->assertSee("Kenapa ini berbahaya?\n\nTentang alert X di lab.", false)
            ->assertSee('Pendamping terpandu');

        // Shown once: a reload does not send it again.
        $this->actingAs($user)->get(route('chat.index'))->assertDontSee('data-autosend', false);
    }

    public function test_a_get_link_cannot_start_an_ai_turn(): void
    {
        $user = User::factory()->create();

        // A link from another site only opens an empty chat (PR #65 review), and an array
        // parameter no longer throws "Array to string conversion".
        $this->actingAs($user)->get('/chat?tanya=Hapus+semua+log&mode=guided_secops_copilot')
            ->assertOk()->assertDontSee('data-autosend', false)->assertDontSee('Hapus semua log');
        $this->actingAs($user)->get('/chat?tanya[]=x&konteks[]=y')->assertOk();
        $this->actingAs($user)->post(route('chat.ask'), ['tanya' => ['x']])->assertSessionHasErrors('tanya');
    }

    public function test_alert_detail_has_tanya_ai_pointing_at_the_chat(): void
    {
        $user = User::factory()->create();
        $alert = SecurityAlert::factory()->for($user)->fromExample('confirmed_threat_awaiting_approval')->create();

        $this->actingAs($user)->get(route('alerts.show', $alert->id))
            ->assertOk()
            ->assertSee('action="'.route('chat.ask').'"', false)
            ->assertSee('name="tanya"', false)
            ->assertSee('Kenapa ini berbahaya?')
            ->assertSee('ID '.$alert->alert_id);
    }

    public function test_chat_refusals_from_the_backend_are_shown_in_indonesian(): void
    {
        [$user, $session] = $this->failedChat('x');

        $this->actingAs($user)->withSession(['error' => 'That question is out of date: the conversation has moved on.'])
            ->get(route('chat.show', $session->id))
            ->assertSee('Pertanyaan ini sudah usang')
            ->assertDontSee('the conversation has moved on');
        $this->actingAs($user)->withSession(['error' => 'That question has already been answered.'])
            ->get(route('chat.show', $session->id))
            ->assertSee('Pertanyaan ini sudah dijawab.');
    }

    public function test_a_stream_failure_is_reported_in_indonesian(): void
    {
        $this->assertStringStartsWith('Asisten berhenti karena kesalahan.', __('The agent stopped with an error. Please try again; details are in the application log.'));
    }
}
