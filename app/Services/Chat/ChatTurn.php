<?php

namespace App\Services\Chat;

use App\Models\ChatMessage;
use App\Models\ChatSession;

/**
 * One saved prompt and the saved answer to it.
 */
final class ChatTurn
{
    public function __construct(
        public readonly ChatSession $session,
        public readonly ChatMessage $prompt,
        public readonly ChatMessage $answer,
    ) {}
}
