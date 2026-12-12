<?php

namespace Tests\Feature\Concerns;

use Illuminate\Support\Sleep;

/**
 * Fixed LLM configuration and response bodies for the chat hub (Pertemuan 11 and 12), so no test
 * depends on the developer's .env or reaches a real model.
 */
trait FakesChatModels
{
    protected function configureChatModels(): void
    {
        config([
            'llm.ollama.base_url' => 'http://localhost:11434',
            'llm.ollama.model' => 'qwen3:14b',
            'llm.ollama.timeout' => 30,
            'llm.senopati.base_url' => 'https://senopati.test/v1',
            'llm.senopati.api_key' => 'sk-senopati',
            'llm.senopati.model' => 'senopati-model',
            'llm.senopati.retries' => 3,
            'llm.senopati.retry_delay_ms' => 10,
        ]);
        Sleep::fake();
    }

    /**
     * @return array<string, mixed>
     */
    protected function ollamaReply(string $content, int $promptTokens = 40, int $completionTokens = 12): array
    {
        return [
            'model' => 'qwen3:14b',
            'message' => ['role' => 'assistant', 'content' => $content],
            'done' => true,
            'prompt_eval_count' => $promptTokens,
            'eval_count' => $completionTokens,
        ];
    }

    /**
     * Ollama's streaming body: one JSON object per line, the last one carrying the token counts.
     *
     * @param  list<string>  $chunks
     */
    protected function ollamaStream(array $chunks, bool $finished = true): string
    {
        $lines = array_map(
            fn (string $chunk) => json_encode(['message' => ['role' => 'assistant', 'content' => $chunk], 'done' => false]),
            $chunks,
        );
        if ($finished) {
            $lines[] = json_encode(['message' => ['role' => 'assistant', 'content' => ''], 'done' => true, 'prompt_eval_count' => 40, 'eval_count' => 12]);
        }

        return implode("\n", $lines)."\n";
    }
}
