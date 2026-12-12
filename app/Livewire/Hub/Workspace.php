<?php

namespace App\Livewire\Hub;

use App\Livewire\Concerns\OwnsChatSessions;
use Illuminate\View\View;
use Livewire\Attributes\Locked;
use Livewire\Component;

/**
 * The split panel: it picks the conversation to open on page load and lays out the three
 * components, which then talk to each other through events.
 */
class Workspace extends Component
{
    use OwnsChatSessions;

    #[Locked]
    public ?int $sessionId = null;

    public function mount(): void
    {
        $requested = request()->query('session');

        if ($requested === null) {
            $this->sessionId = $this->ownSessions()->latest('updated_at')->latest('id')->value('id');

            return;
        }

        abort_unless(is_string($requested) && ctype_digit($requested), 404);
        $this->sessionId = $this->ownSession((int) $requested)->id;
    }

    public function render(): View
    {
        return view('livewire.hub.workspace')->layout('layouts.app', [
            'title' => 'Workspace',
            'section' => 'Workspace',
            'breadcrumb' => 'Live chat',
            'model' => config('llm.ollama.model'),
        ]);
    }
}
