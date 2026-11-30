<?php

namespace App\Services\Chat;

use App\Agent\LlmException;
use App\Models\ChatMessage;
use App\Models\ChatSession;
use App\Models\User;
use App\Services\Llm\LlmGateway;
use Closure;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/**
 * The chat turn shared by the REST API and the Livewire workspace: save the prompt, ask the model,
 * save the answer.
 */
class ChatService
{
    public const MAX_PROMPT_CHARS = 1000;

    public const NEW_TITLE = 'New chat';

    public function __construct(private readonly LlmGateway $llm) {}

    public function createSession(User $user, string $title = self::NEW_TITLE): ChatSession
    {
        return $user->chatSessions()->create([
            'title' => Str::limit(Str::squish($title), 60),
            'session_uuid' => (string) Str::uuid(),
            'status' => 'active',
            'agent_mode' => 'guided_secops_copilot',
        ]);
    }

    /**
     * The prompt is committed before the model is called, so it survives a failed or interrupted
     * answer. No database transaction stays open while waiting for the model.
     *
     * @param  (Closure(string, bool): void)|null  $onDelta  see LlmGateway::complete()
     *
     * @throws ChatBusyException when this conversation is already waiting for an answer
     * @throws LlmException when no model can answer
     */
    public function send(ChatSession $session, string $prompt, ?Closure $onDelta = null): ChatTurn
    {
        $seconds = $this->llm->worstCaseSeconds() + 30;
        $lock = Cache::lock('chat-turn:'.$session->id, $seconds);
        if (! $lock->get()) {
            throw new ChatBusyException;
        }

        try {
            // A web request would be cut off at max_execution_time; the console has no limit.
            if (! app()->runningInConsole()) {
                set_time_limit($seconds);
            }
            $question = $this->savePrompt($session, $prompt);
            $completion = $this->llm->complete($this->history($session), $onDelta);

            $answer = DB::transaction(function () use ($session, $question, $completion) {
                // The prompt tokens (system prompt and history included) belong to the user's turn,
                // so the two rows together record everything the exchange consumed.
                if ($completion->promptTokens > 0) {
                    $question->update(['token_count' => $completion->promptTokens]);
                }
                $answer = $this->append($session, [
                    'role' => 'assistant',
                    'content' => $completion->content,
                    'reasoning' => $completion->reasoning,
                    'model_used' => $completion->model,
                    'token_count' => $completion->completionTokens ?: $this->estimateTokens($completion->content),
                ]);
                $session->touch();

                return $answer;
            });

            return new ChatTurn($session, $question, $answer);
        } finally {
            $lock->release();
        }
    }

    private function savePrompt(ChatSession $session, string $prompt): ChatMessage
    {
        return DB::transaction(function () use ($session, $prompt) {
            if ($session->title === self::NEW_TITLE) {
                $session->title = Str::limit(Str::squish($prompt), 60);
            }
            $session->updated_at = now();
            $session->save();

            return $this->append($session, [
                'role' => 'user',
                'content' => $prompt,
                'token_count' => $this->estimateTokens($prompt),
            ]);
        });
    }

    /**
     * @param  array<string, mixed>  $attributes
     */
    private function append(ChatSession $session, array $attributes): ChatMessage
    {
        return $session->chatMessages()->create($attributes + [
            'sequence_number' => (int) $session->chatMessages()->max('sequence_number') + 1,
        ]);
    }

    /**
     * @return list<array{role: string, content: string}>
     */
    private function history(ChatSession $session): array
    {
        $recent = $session->chatMessages()
            ->whereIn('role', ['user', 'assistant'])
            ->orderByDesc('sequence_number')
            ->limit(config('llm.history_messages'))
            ->get(['role', 'content'])
            ->reverse()
            ->map(fn (ChatMessage $message) => ['role' => $message->role, 'content' => $message->content])
            ->values()
            ->all();

        return [['role' => 'system', 'content' => config('llm.system_prompt')], ...$recent];
    }

    private function estimateTokens(string $text): int
    {
        return (int) ceil(mb_strlen($text) / 4);
    }
}
