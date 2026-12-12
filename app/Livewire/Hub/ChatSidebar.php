<?php

namespace App\Livewire\Hub;

use App\Livewire\Concerns\OwnsChatSessions;
use App\Services\Chat\ChatService;
use Illuminate\View\View;
use Livewire\Attributes\Locked;
use Livewire\Attributes\On;
use Livewire\Component;

class ChatSidebar extends Component
{
    use OwnsChatSessions;

    private const LIMIT = 50;

    #[Locked]
    public ?int $activeId = null;

    public function mount(?int $sessionId = null): void
    {
        $this->activeId = $sessionId;
    }

    public function newChat(ChatService $chat): void
    {
        $this->activate($chat->createSession(auth()->user())->id);
    }

    public function select(int $sessionId): void
    {
        $this->activate($this->ownSession($sessionId)->id);
    }

    /** The chat box saved something: re-render so titles, counts and order are current. */
    #[On('chat-updated')]
    public function refreshList(int $sessionId): void
    {
        $this->activeId = $sessionId;
    }

    public function render(): View
    {
        return view('livewire.hub.chat-sidebar', [
            // withCount: one query for the list, however many conversations there are.
            'sessions' => $this->ownSessions()
                ->withCount(['chatMessages' => fn ($query) => $query->whereIn('role', ['user', 'assistant'])])
                ->latest('updated_at')
                ->latest('id')
                ->limit(self::LIMIT)
                ->get(),
        ]);
    }

    private function activate(int $sessionId): void
    {
        $this->activeId = $sessionId;
        $this->dispatch('session-selected', sessionId: $sessionId);
    }
}
