<?php

namespace App\Http\Controllers;

use App\Agent\AgentRunner;
use App\Agent\ApprovalLedger;
use App\Models\ChatMessage;
use App\Models\ChatSession;
use App\Models\ToolExecutionLog;
use App\Support\ChatModes;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Str;
use Illuminate\View\View;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

class ChatSessionController extends Controller
{
    /**
     * The operator's conversations, plus what the agent has done across them.
     */
    /** A new, empty chat: the greeting with the message box in the middle. */
    public function index(Request $request): View
    {
        return view('chat.index', ['sidebarSessions' => $this->sidebarSessions($request)]);
    }

    /**
     * "Tanya AI" from another page. The question arrives by POST (CSRF-checked) and is handed to
     * the new chat through the session, so a link from another site can never start an AI turn.
     */
    public function ask(Request $request): RedirectResponse
    {
        $validated = $request->validate([
            'tanya' => ['required', 'string', 'min:2', 'max:3000'],
            'konteks' => ['nullable', 'string', 'max:1000'],
            'mode' => ['nullable', 'string'],
        ]);
        $question = mb_substr(trim(trim($validated['tanya'])."\n\n".trim((string) ($validated['konteks'] ?? ''))), 0, 4000);
        $mode = array_key_exists((string) ($validated['mode'] ?? ''), ChatModes::all()) ? $validated['mode'] : null;

        return redirect()->route('chat.index')->with('ask', ['question' => $question, 'mode' => $mode]);
    }

    public function show(Request $request, int $id): View
    {
        // Nested eager loading keeps the page at a constant number of queries however long the thread.
        $chatSession = ChatSession::with([
            'user',
            'chatMessages' => function ($query) {
                $query->orderBy('sequence_number', 'asc')->orderBy('created_at', 'asc');
            },
            'chatMessages.toolExecutionLogs.loggable',
            'chatMessages.toolExecutionLogs.evidenceArtifacts',
        ])->find($id);

        if ($chatSession === null || ! Gate::forUser($request->user())->allows('view', $chatSession)) {
            abort(404);
        }

        return view('chat.show', [
            'chatSession' => $chatSession,
            'sidebarSessions' => $this->sidebarSessions($request),
        ]);
    }

    /** The first message of a new chat creates it, named after that message, and runs the agent. */
    public function store(Request $request, AgentRunner $agent): Response
    {
        $validated = $request->validate([
            'content' => 'required|string|min:2|max:4000',
            'agent_mode' => 'required|string|in:'.implode(',', array_keys(ChatSession::MODES)),
        ]);

        $session = ChatSession::create([
            'user_id' => $request->user()->id,
            'title' => Str::limit(Str::squish($validated['content']), 57),
            'session_uuid' => (string) Str::uuid(),
            'status' => 'active',
            'agent_mode' => $validated['agent_mode'],
        ]);
        $this->addUserMessage($session, $validated['content']);

        return $this->answer($request, $session, $agent);
    }

    /**
     * Send a message and let the agent answer it.
     *
     * The LLM decides which tools to call (harness investigations, findings archive, NVD); each
     * call is stored as a polymorphic ToolExecutionLog on the assistant's reply.
     */
    public function sendMessage(Request $request, int $id, AgentRunner $agent): Response
    {
        $validated = $request->validate([
            'content' => 'required|string|min:2|max:4000',
        ]);

        $session = $this->ownedSession($request, $id);
        $this->addUserMessage($session, $validated['content']);

        return $this->answer($request, $session, $agent);
    }

    /**
     * The operator answers what the agent was waiting for: approve or decline a harness step, or
     * supply missing context (which machine?). The answer becomes a chat message, so the agent
     * (and anyone reading the conversation later) sees exactly what was decided.
     */
    public function resolveAction(Request $request, int $id, int $message, AgentRunner $agent, ApprovalLedger $ledger): Response
    {
        $session = $this->ownedSession($request, $id);

        // Claim the question atomically: lock the message row, re-check it is unanswered and is
        // still the latest message of the conversation, and mark it resolved before anything
        // else happens. A double-submit or a stale tab cannot grant an approval twice (M-8).
        $claimed = DB::transaction(function () use ($session, $message): array {
            $assistant = $session->chatMessages()->where('role', 'assistant')->lockForUpdate()->findOrFail($message);
            [$action, $refusal] = $this->checkActionClaimable($session, $assistant);
            if ($refusal !== null) {
                return [null, null, $refusal];
            }

            return [$assistant, $action, null];
        });
        [$assistant, $action, $refusal] = $claimed;
        if ($refusal !== null) {
            return redirect()->to(route('chat.show', $session->id).'#latest')->with('error', $refusal);
        }

        $skill = str_replace('_', ' ', (string) ($action['skill'] ?? 'investigation'));
        if ($action['type'] === 'approval') {
            $decision = $request->validate(['decision' => 'required|in:approve,decline'])['decision'];
            $tools = collect($action['requests'] ?? [])->pluck('provider')->unique()->implode(' and ');
            if ($decision === 'approve') {
                // One "yes" per request the operator saw is granted below, once the claim is won.
                $text = "I approve using {$tools} for the {$skill}".(! empty($action['target']) ? " on {$action['target']}" : '').'. Run it again with my approval and tell me what it finds.';
            } else {
                $text = "I decline: do not use {$tools}. Continue without it and tell me what that leaves unknown.";
            }
            $resolution = $decision;
        } else {
            $field = $action['fields'][0] ?? ['name' => 'target', 'options' => []];
            $value = $request->validate([$field['name'] => ['required', 'string', 'in:'.implode(',', $field['options'])]])[$field['name']];
            $text = "Use {$value} for the {$skill}.".(! empty($action['objective']) ? ' Goal: '.$action['objective'] : '');
            $resolution = $value;
        }

        $claimError = DB::transaction(function () use ($session, $assistant, $resolution): ?string {
            $fresh = ChatMessage::whereKey($assistant->id)->lockForUpdate()->first();
            [$current, $refusal] = $this->checkActionClaimable($session, $fresh);
            if ($refusal !== null) {
                return $refusal;
            }
            $fresh->update(['pending_action' => $current + ['resolved' => $resolution, 'resolved_at' => now()->toIso8601String()]]);

            return null;
        });
        if ($claimError !== null) {
            return redirect()->to(route('chat.show', $session->id).'#latest')->with('error', $claimError);
        }
        if ($action['type'] === 'approval' && $resolution === 'approve') {
            // Granted only after this request won the claim, and keyed to the signed-in operator.
            $ledger->grant((string) $action['skill'], $action['target'] ?? null, array_fill(0, count($action['requests'] ?? []), true), (int) $request->user()->id);
        }
        $this->addUserMessage($session, $text);

        return $this->answer($request, $session, $agent);
    }

    /**
     * Re-verify under lock that the assistant message still holds an unanswered pending_action
     * and remains the latest message in the conversation.
     *
     * @return array{0: ?array<string, mixed>, 1: ?string}
     */
    private function checkActionClaimable(ChatSession $session, ?ChatMessage $assistant): array
    {
        $action = $assistant?->pending_action;
        if (! is_array($action) || isset($action['resolved'])) {
            return [null, 'That question has already been answered.'];
        }
        $latestId = $session->chatMessages()->orderByDesc('sequence_number')->orderByDesc('id')->lockForUpdate()->value('id');
        if ((int) $latestId !== (int) $assistant->id) {
            return [null, 'That question is out of date: the conversation has moved on.'];
        }

        return [$action, null];
    }

    /** The signed-in user's chats for the sidebar, most recently used first. */
    private function sidebarSessions(Request $request)
    {
        return $request->user()->chatSessions()->latest('updated_at')->limit(100)->get(['id', 'title', 'agent_mode', 'updated_at']);
    }

    private function addUserMessage(ChatSession $session, string $content): void
    {
        ChatMessage::create([
            'chat_session_id' => $session->id,
            'role' => 'user',
            'content' => $content,
            'token_count' => (int) ceil(mb_strlen($content) / 4),
            'sequence_number' => (int) $session->chatMessages()->max('sequence_number') + 1,
        ]);
    }

    /**
     * Run the agent. A browser that asks for NDJSON gets every step as it happens (one JSON object
     * per line); anything else waits and is redirected to the conversation. Streaming the same
     * response, rather than polling a second URL, is what makes live progress work on the
     * single-threaded `php artisan serve`.
     */
    private function answer(Request $request, ChatSession $session, AgentRunner $agent): Response
    {
        // An investigation plus several LLM turns can take a minute or two.
        set_time_limit(2 * (int) config('agent.harness.timeout') + 6 * (int) config('agent.llm.timeout'));

        if (! str_contains((string) $request->header('Accept'), 'application/x-ndjson')) {
            $agent->respond($session);
            // Touch the session so the most recently used conversation is listed first.
            $session->touch();

            return redirect()->to(route('chat.show', $session->id).'#latest');
        }

        return response()->stream(function () use ($session, $agent) {
            ignore_user_abort(true); // closing the tab must not leave a half-written reply
            if (! app()->runningUnitTests()) {
                while (ob_get_level() > 0) {
                    ob_end_flush();
                }
            }
            $send = function (array $event): void {
                echo json_encode($event, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE)."\n";
                if (! app()->runningUnitTests()) {
                    flush();
                }
            };
            // Where to send a retry: a new chat already exists once the stream starts.
            $send(['type' => 'started', 'message_url' => route('chat.message', $session->id)]);
            try {
                $reply = $agent->respond($session, $send);
                $session->touch();
                $send(['type' => 'done', 'url' => route('chat.show', ['id' => $session->id, 'reply' => $reply->id]).'#latest']);
            } catch (Throwable $e) {
                report($e);
                $send(['type' => 'error', 'message' => __('The agent stopped with an error. Please try again; details are in the application log.')]);
            }
        }, 200, [
            'Content-Type' => 'application/x-ndjson; charset=utf-8',
            'Cache-Control' => 'no-cache, no-transform',
            'X-Accel-Buffering' => 'no',
        ]);
    }

    /**
     * Sessions are private to their owner: anyone else gets a 404, not a 403, so ids cannot be
     * probed.
     */
    private function ownedSession(Request $request, int $id): ChatSession
    {
        $session = ChatSession::find($id);
        if ($session === null || ! Gate::forUser($request->user())->allows('update', $session)) {
            abort(404);
        }

        return $session;
    }
}
