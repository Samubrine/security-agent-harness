<?php

namespace App\Livewire\Hub;

use App\Agent\LlmException;
use App\Livewire\Concerns\OwnsChatSessions;
use App\Services\Chat\ChatBusyException;
use App\Services\Chat\ChatService;
use Illuminate\View\View;
use Livewire\Attributes\Locked;
use Livewire\Attributes\On;
use Livewire\Attributes\Url;
use Livewire\Component;
use Throwable;

class ChatBox extends Component
{
    use OwnsChatSessions;

    /** Kept in the address bar, so a refresh reopens the same conversation. */
    #[Locked]
    #[Url(as: 'session')]
    public ?int $sessionId = null;

    public string $prompt = '';

    public ?string $error = null;

    public function mount(?int $sessionId = null): void
    {
        $this->sessionId = $sessionId === null ? null : $this->ownSession($sessionId)->id;
    }

    #[On('session-selected')]
    public function open(int $sessionId): void
    {
        $this->sessionId = $this->ownSession($sessionId)->id;
        $this->error = null;
        $this->resetValidation();
    }

    public function updatedPrompt(): void
    {
        // Only the length while typing; "required" would complain as soon as the box is emptied.
        $this->resetValidation('prompt');
        $this->validateOnly('prompt', ['prompt' => 'max:'.ChatService::MAX_PROMPT_CHARS]);
    }

    public function send(ChatService $chat): void
    {
        $this->error = null;
        $this->validate(['prompt' => ['required', 'string', 'max:'.ChatService::MAX_PROMPT_CHARS]]);

        $prompt = trim($this->prompt);
        $session = $this->sessionId === null
            ? $chat->createSession(auth()->user())
            : $this->ownSession($this->sessionId);

        // wire:stream inserts what it receives as HTML, so everything streamed is escaped here.
        $this->stream(to: 'pending-prompt', content: e($prompt), replace: true);

        try {
            $chat->send($session, $prompt, function (string $text, bool $restart): void {
                $this->stream(to: 'answer', content: e($text), replace: $restart);
            });
            $this->prompt = '';
        } catch (ChatBusyException $e) {
            $this->error = $e->getMessage();

            return;
        } catch (LlmException $e) {
            $this->error = $e->getMessage();
            $this->prompt = ''; // the prompt is already saved and shown in the thread
        } catch (Throwable $e) {
            report($e);
            $this->error = 'Something went wrong while answering. Please try again.';
        }

        $this->sessionId = $session->id;
        $this->dispatch('chat-updated', sessionId: $session->id);
    }

    public function render(): View
    {
        return view('livewire.hub.chat-box', [
            'session' => $this->sessionId === null ? null : $this->ownSessions()
                ->with(['chatMessages' => fn ($query) => $query
                    ->whereIn('role', ['user', 'assistant'])
                    ->orderBy('sequence_number')])
                ->findOrFail($this->sessionId),
            'remaining' => ChatService::MAX_PROMPT_CHARS - mb_strlen($this->prompt),
        ]);
    }
}
