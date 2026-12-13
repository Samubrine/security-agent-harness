<?php

namespace App\Agent;

use RuntimeException;

class LlmException extends RuntimeException
{
    /**
     * Operator-safe text: no internal URLs, hostnames, addresses or upstream response bodies (M-9).
     * The full message stays in the application log only.
     */
    public function userMessage(): string
    {
        $text = (string) $this->getMessage();
        $text = preg_replace('#https?://\S+#i', '[gateway]', $text) ?? $text;
        $text = preg_replace('/\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b/', '[address]', $text) ?? $text;
        $text = preg_replace('/cURL error \d+:[^\n]*/i', 'connection error', $text) ?? $text;

        return mb_substr(trim($text), 0, 240);
    }
}
