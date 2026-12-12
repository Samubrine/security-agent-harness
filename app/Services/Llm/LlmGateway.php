<?php

namespace App\Services\Llm;

use App\Agent\LlmClient;
use App\Agent\LlmException;
use Closure;
use GuzzleHttp\Psr7\Utils;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Sleep;
use Psr\Http\Message\StreamInterface;
use Throwable;

/**
 * Asks the local Ollama model, and falls back to Senopati AI ITS when Ollama cannot answer.
 *
 * With an $onDelta callback the answer is delivered in pieces as it is written. The callback gets
 * the new text and a "restart" flag, which is true when text already delivered must be discarded
 * because Ollama failed halfway and the fallback is answering instead.
 */
class LlmGateway
{
    private const CONNECT_TIMEOUT = 3;

    /**
     * @param  list<array{role: string, content: string}>  $messages
     * @param  (Closure(string, bool): void)|null  $onDelta
     *
     * @throws LlmException when no provider can answer
     */
    public function complete(array $messages, ?Closure $onDelta = null): ChatCompletion
    {
        $delivered = false;
        $deliver = $onDelta === null ? null : function (string $text) use ($onDelta, &$delivered): void {
            $delivered = true;
            $onDelta($text, false);
        };

        try {
            return $this->ollama($messages, $deliver);
        } catch (Throwable $e) {
            Log::warning('Ollama could not answer; falling back to Senopati AI.', ['error' => $e->getMessage()]);
        }

        $completion = $this->senopati($messages);
        if ($onDelta !== null) {
            $onDelta($completion->content, $delivered);
        }

        return $completion;
    }

    /** The longest a complete() call can take, in seconds. */
    public function worstCaseSeconds(): int
    {
        $senopati = config('llm.senopati');
        $attempts = $senopati['retries'] + 1;

        return config('llm.ollama.timeout')
            + $attempts * $senopati['timeout']
            + (int) ceil($attempts * $attempts * $senopati['retry_delay_ms'] / 1000);
    }

    /**
     * @param  list<array{role: string, content: string}>  $messages
     * @param  (Closure(string): void)|null  $deliver
     */
    private function ollama(array $messages, ?Closure $deliver): ChatCompletion
    {
        $config = config('llm.ollama');
        $streaming = $deliver !== null;

        $response = Http::timeout($config['timeout'])
            ->connectTimeout(self::CONNECT_TIMEOUT)
            ->acceptJson()
            ->withOptions($streaming ? ['stream' => true, 'read_timeout' => $config['timeout']] : [])
            ->post($config['base_url'].'/api/chat', [
                'model' => $config['model'],
                'messages' => $messages,
                'stream' => $streaming,
            ]);

        if ($response->failed()) {
            throw new LlmException('Ollama returned HTTP '.$response->status().'.', $response->status());
        }

        if ($streaming) {
            return $this->readStream($response, $config['model'], $deliver);
        }

        return $this->completion(
            (string) $response->json('message.content'),
            $response->json('message.thinking'),
            $config['model'],
            (int) $response->json('prompt_eval_count'),
            (int) $response->json('eval_count'),
        );
    }

    /**
     * Ollama streams one JSON object per line and marks the last one with "done".
     *
     * @param  Closure(string): void  $deliver
     */
    private function readStream(Response $response, string $model, Closure $deliver): ChatCompletion
    {
        $raw = '';
        $thinking = '';
        $sent = 0;

        foreach ($this->lines($response->toPsrResponse()->getBody()) as $chunk) {
            if (isset($chunk['error'])) {
                throw new LlmException('Ollama stopped: '.$chunk['error']);
            }
            $raw .= $chunk['message']['content'] ?? '';
            $thinking .= $chunk['message']['thinking'] ?? '';
            $done = (bool) ($chunk['done'] ?? false);

            $visible = $this->visibleText($raw, $done);
            if (strlen($visible) > $sent) {
                $deliver(substr($visible, $sent));
                $sent = strlen($visible);
            }

            if ($done) {
                return $this->completion(
                    $raw,
                    $thinking,
                    $model,
                    (int) ($chunk['prompt_eval_count'] ?? 0),
                    (int) ($chunk['eval_count'] ?? 0),
                );
            }
        }

        throw new LlmException('The Ollama stream ended before the answer was complete.');
    }

    /**
     * @return iterable<array<string, mixed>>
     */
    private function lines(StreamInterface $body): iterable
    {
        while (! $body->eof()) {
            $chunk = json_decode(trim(Utils::readLine($body)), true);
            if (is_array($chunk)) {
                yield $chunk;
            }
        }
    }

    /**
     * The part of a partial answer that is safe to show: no <think> block, and (until the answer is
     * complete) no half-written "<think" tag at the end.
     */
    private function visibleText(string $raw, bool $complete): string
    {
        [$visible] = LlmClient::splitReasoning($raw);
        if ($complete) {
            return $visible;
        }

        for ($length = strlen('<think>') - 1; $length > 0; $length--) {
            if (str_ends_with(strtolower($visible), substr('<think>', 0, $length))) {
                return rtrim(substr($visible, 0, -$length));
            }
        }

        return $visible;
    }

    /**
     * @param  list<array{role: string, content: string}>  $messages
     */
    private function senopati(array $messages): ChatCompletion
    {
        $config = config('llm.senopati');
        $client = new LlmClient(
            baseUrl: $config['base_url'],
            apiKey: $config['api_key'],
            model: $config['model'],
            timeout: $config['timeout'],
            rateLimitRetries: 0, // retried here, together with every other kind of failure
        );

        $attempts = $config['retries'] + 1;
        for ($attempt = 1; $attempt <= $attempts; $attempt++) {
            try {
                $reply = $client->chat($messages);

                return $this->completion(
                    $reply->content,
                    $reply->reasoning,
                    $config['model'],
                    $reply->promptTokens,
                    $reply->completionTokens,
                );
            } catch (Throwable $e) {
                Log::warning("Senopati AI attempt {$attempt} of {$attempts} failed.", ['error' => $e->getMessage()]);
                if ($attempt < $attempts) {
                    Sleep::for($attempt * $config['retry_delay_ms'])->milliseconds();
                }
            }
        }

        throw new LlmException('No language model could answer right now. Your message was saved; please try again in a moment.');
    }

    private function completion(string $raw, ?string $thinking, string $model, int $promptTokens, int $completionTokens): ChatCompletion
    {
        [$content, $reasoning] = LlmClient::splitReasoning($raw);
        if ($content === '') {
            throw new LlmException('The model returned an empty answer.');
        }

        return new ChatCompletion($content, $reasoning ?? (trim((string) $thinking) ?: null), $model, $promptTokens, $completionTokens);
    }
}
