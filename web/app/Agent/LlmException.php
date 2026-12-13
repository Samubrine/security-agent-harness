<?php

namespace App\Agent;

use App\Agent\Harness\JsonOutput;
use RuntimeException;

class LlmException extends RuntimeException
{
    /**
     * Operator-safe text: no internal URLs, hostnames, addresses, filesystem paths or upstream response bodies (M-9).
     * The full message stays in the application log only.
     */
    public function userMessage(): string
    {
        $text = preg_replace('/cURL error \d+:[^\n]*/i', 'connection error', (string) $this->getMessage()) ?? (string) $this->getMessage();

        return JsonOutput::sanitize($text, 240, '[gateway]');
    }
}
