@php
    $md = fn ($text) => \Illuminate\Support\Str::markdown((string) $text, ['html_input' => 'escape', 'allow_unsafe_links' => false]);
    $messages = $chatSession->chatMessages;
    $lastId = $messages->last()?->id;
@endphp
<x-app-layout>
    <x-slot name="title">{{ $chatSession->title }}</x-slot>
    <x-slot name="chatShell">1</x-slot>

    <div class="chat-shell" x-data="chatShell" :class="{ 'sidebar-closed': !open, 'is-ready': ready }">
        @include('chat.partials.sidebar', ['activeId' => $chatSession->id])

        <div class="chat-pane" x-data="agentChat">
            @include('chat.partials.pane-bar')

            <section class="chat-scroll" aria-label="Conversation">
                <div class="thread">
                <div class="conversation">
                        @forelse ($messages as $msg)
                            @if ($msg->role === 'system')
                                <div class="msg-system" @if($msg->id === $lastId) id="latest" @endif>{{ $msg->content }}</div>
                            @elseif ($msg->role === 'user')
                                <div class="msg-user" @if($msg->id === $lastId) id="latest" @endif>
                                    <div class="msg-meta">{{ preg_replace('/\s*\(.*\)/', '', $chatSession->user->name ?? 'Operator') }} · {{ $msg->created_at->format('H:i') }}</div>
                                    <div class="msg-text">{{ $msg->content }}</div>
                                </div>
                            @else
                                <article class="msg-agent" @if($msg->id === $lastId) id="latest" tabindex="-1" @endif aria-label="Agent answer">
                                    <div class="msg-meta">
                                        <strong>AEGIS</strong>
                                        <span>{{ $msg->created_at->format('H:i') }}</span>
                                        <span class="badge">{{ number_format($msg->token_count) }} tokens</span>
                                        @if ($msg->toolExecutionLogs->isNotEmpty())<span class="badge">{{ $msg->toolExecutionLogs->count() }} tool {{ \Illuminate\Support\Str::plural('call', $msg->toolExecutionLogs->count()) }}</span>@endif
                                    </div>

                                    @if ($msg->toolExecutionLogs->isNotEmpty())
                                        <div class="steps">
                                            <div class="steps-title"><span>What the agent did</span><span>tool_execution_logs</span></div>
                                            @foreach ($msg->toolExecutionLogs->sortBy('id') as $toolLog)
                                                @include('chat.partials.tool-log', ['toolLog' => $toolLog])
                                            @endforeach
                                        </div>
                                    @endif

                                    @if ($msg->reasoning)
                                        <details class="reasoning">
                                            <summary>Show reasoning</summary>
                                            <div class="rendered-report">{!! $md($msg->reasoning) !!}</div>
                                        </details>
                                    @endif

                                    <div class="rendered-report">{!! $md($msg->content) !!}</div>

                                    @include('chat.partials.fact-check', ['check' => $msg->claim_check])
                                    @if (is_array($msg->pending_action))
                                        @include('chat.partials.pending-action', ['action' => $msg->pending_action, 'message' => $msg, 'isLatest' => $msg->id === $lastId])
                                    @endif
                                </article>
                            @endif
                        @empty
                            <div class="empty" x-show="!pending">
                                <span class="empty-icon"><svg class="icon" aria-hidden="true"><use href="#i-shield"/></svg></span>
                                <strong>Ask your first question</strong>
                                <p>Pick a suggestion, or describe what you want checked in your own words.</p>
                                <div class="chips" aria-label="Suggested questions">
                                    @foreach ([
                                        'Is lab-web-01 safe? Check it and explain the most serious risks.',
                                        'Was Tomcat on lab-web-01 really patched? Check against the asset inventory.',
                                        'Scan the web server.',
                                        'Analyse lab-logs. Did someone break in?',
                                    ] as $prompt)
                                        <button type="button" class="button small" @click="$refs.input.value = @js($prompt); invalid = false; $refs.input.focus()">{{ $prompt }}</button>
                                    @endforeach
                                </div>
                            </div>
                        @endforelse
                    @include('chat.partials.live-turn')
                </div>
                </div>
            </section>

            <section class="composer" aria-label="Message the agent">
                <div class="composer-inner">
                    @include('chat.partials.composer-form', ['action' => route('chat.message', $chatSession->id), 'withMode' => false])
                </div>
            </section>
        </div>
    </div>
</x-app-layout>
