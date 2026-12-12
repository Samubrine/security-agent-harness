<?php

namespace App\Livewire\Concerns;

use App\Models\ChatSession;
use Illuminate\Database\Eloquent\Builder;

/**
 * Every session a component reads or writes goes through here, so it is always the signed-in
 * user's. Someone else's id is a 404, as elsewhere in the app.
 */
trait OwnsChatSessions
{
    /**
     * @return Builder<ChatSession>
     */
    protected function ownSessions(): Builder
    {
        return ChatSession::whereBelongsTo(auth()->user());
    }

    protected function ownSession(int $id): ChatSession
    {
        return $this->ownSessions()->find($id) ?? abort(404);
    }
}
