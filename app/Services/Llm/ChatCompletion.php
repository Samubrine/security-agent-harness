<?php

namespace App\Services\Llm;

/**
 * One finished answer, from whichever provider produced it.
 */
final class ChatCompletion
{
    public function __construct(
        public readonly string $content,
        public readonly ?string $reasoning,
        public readonly string $model,
        public readonly int $promptTokens = 0,
        public readonly int $completionTokens = 0,
    ) {}
}
