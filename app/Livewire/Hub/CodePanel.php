<?php

namespace App\Livewire\Hub;

use App\Livewire\Concerns\OwnsChatSessions;
use App\Models\ChatMessage;
use App\Support\CodeBlocks;
use Illuminate\Support\Collection;
use Illuminate\View\View;
use Livewire\Attributes\Locked;
use Livewire\Attributes\On;
use Livewire\Component;

/**
 * Code Visualizer: the fenced code blocks of the open conversation's answers, newest first. It
 * only displays them; nothing from a model is ever executed.
 */
class CodePanel extends Component
{
    use OwnsChatSessions;

    #[Locked]
    public ?int $sessionId = null;

    public function mount(?int $sessionId = null): void
    {
        $this->sessionId = $sessionId === null ? null : $this->ownSession($sessionId)->id;
    }

    #[On('session-selected')]
    #[On('chat-updated')]
    public function show(int $sessionId): void
    {
        $this->sessionId = $this->ownSession($sessionId)->id;
    }

    public function render(): View
    {
        return view('livewire.hub.code-panel', ['blocks' => $this->blocks()]);
    }

    /**
     * @return Collection<int, array{key: string, language: string, code: string, number: int}>
     */
    private function blocks(): Collection
    {
        if ($this->sessionId === null) {
            return collect();
        }

        return $this->ownSession($this->sessionId)
            ->chatMessages()
            ->where('role', 'assistant')
            ->where('content', 'like', '%```%')
            ->orderByDesc('sequence_number')
            ->get(['id', 'content', 'sequence_number'])
            ->flatMap(fn (ChatMessage $message) => collect(CodeBlocks::extract($message->content))
                ->map(fn (array $block, int $index) => $block + [
                    'key' => 'code-'.$message->id.'-'.$index,
                    'number' => $message->sequence_number,
                ]));
    }
}
