<?php

namespace App\Http\Controllers\Api;

use App\Agent\LlmException;
use App\Http\Controllers\Controller;
use App\Http\Requests\Api\ChatAiRequest;
use App\Http\Resources\ChatAiResource;
use App\Models\ChatSession;
use App\Services\Chat\ChatBusyException;
use App\Services\Chat\ChatService;
use Illuminate\Http\JsonResponse;
use Symfony\Component\HttpFoundation\StreamedResponse;
use Throwable;

class ChatAiController extends Controller
{
    private const UNEXPECTED_ERROR = 'Something went wrong while answering. Please try again.';

    public function __construct(private readonly ChatService $chat) {}

    /** Answer a prompt and return it as one JSON document. */
    public function store(ChatAiRequest $request): JsonResponse
    {
        $session = $this->session($request);

        try {
            $turn = $this->chat->send($session, $request->validated('prompt'));
        } catch (ChatBusyException $e) {
            return $this->failure($session, $e->getMessage(), 409);
        } catch (LlmException $e) {
            return $this->failure($session, $e->getMessage(), 503);
        } catch (Throwable $e) {
            report($e);

            return $this->failure($session, self::UNEXPECTED_ERROR, 500);
        }

        return (new ChatAiResource($turn))->response()->setStatusCode(200);
    }

    /**
     * Answer a prompt as Server-Sent Events: "token" events while the model writes, "reset" if the
     * text so far must be discarded, then one "done" (the same document as store()) or "error".
     */
    public function stream(ChatAiRequest $request): StreamedResponse
    {
        $session = $this->session($request);
        $prompt = $request->validated('prompt');

        return response()->stream(function () use ($request, $session, $prompt) {
            ignore_user_abort(true); // a client that disconnects must not leave half a turn
            if (! app()->runningUnitTests()) {
                while (ob_get_level() > 0) {
                    ob_end_flush();
                }
            }

            try {
                $turn = $this->chat->send($session, $prompt, function (string $text, bool $restart): void {
                    if ($restart) {
                        $this->event('reset', []);
                    }
                    $this->event('token', ['text' => $text]);
                });
                $this->event('done', ['status' => 'success', 'data' => (new ChatAiResource($turn))->resolve($request)]);
            } catch (ChatBusyException|LlmException $e) {
                $this->event('error', ['status' => 'error', 'message' => $e->getMessage()]);
            } catch (Throwable $e) {
                report($e);
                $this->event('error', ['status' => 'error', 'message' => self::UNEXPECTED_ERROR]);
            }
        }, 200, [
            'Content-Type' => 'text/event-stream',
            'Cache-Control' => 'no-cache, no-transform',
            'X-Accel-Buffering' => 'no',
        ]);
    }

    /**
     * The caller's own session, or a new one. Someone else's id is a 404, as elsewhere in the app.
     */
    private function session(ChatAiRequest $request): ChatSession
    {
        $id = $request->validated('session_id');

        return $id === null
            ? $this->chat->createSession($request->user(), $request->validated('prompt'))
            : ChatSession::whereBelongsTo($request->user())->findOrFail($id);
    }

    private function failure(ChatSession $session, string $message, int $status): JsonResponse
    {
        return response()->json([
            'status' => 'error',
            'message' => $message,
            'data' => ['session_id' => $session->id],
        ], $status);
    }

    /**
     * @param  array<string, mixed>  $data
     */
    private function event(string $name, array $data): void
    {
        echo "event: {$name}\ndata: ".json_encode((object) $data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE)."\n\n";
        if (ob_get_level() > 0) {
            ob_flush();
        }
        flush();
    }
}
