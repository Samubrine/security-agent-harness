@php
    $md = fn ($text) => \Illuminate\Support\Str::markdown((string) $text, ['html_input' => 'escape', 'allow_unsafe_links' => false]);
    $messages = $chatSession->chatMessages;
    $lastId = $messages->last()?->id;
    // The backend stores an AI-server failure as a normal answer starting with this line.
    $llmFailed = fn ($msg) => str_contains((string) $msg->content, '**The language model could not be reached.**');
    $question = null;
@endphp
<x-console-layout :wide="true">
    <x-slot name="title">{{ $chatSession->title }}</x-slot>

    <div class="chat-shell" x-data="chatShell" :class="{ 'sidebar-closed': !open, 'is-ready': ready }">
        @include('chat.partials.sidebar', ['activeId' => $chatSession->id])

        <div class="chat-pane" x-data="agentChat">
            @include('chat.partials.pane-bar')

            <section class="chat-scroll" aria-label="Percakapan">
                <div class="thread">
                <div class="conversation">
                        @forelse ($messages as $msg)
                            @if ($msg->role === 'system')
                                <div class="msg-system" @if($msg->id === $lastId) id="latest" @endif>{{ $msg->content }}</div>
                            @elseif ($msg->role === 'user')
                                @php($question = $msg->content)
                                <div class="msg-user" @if($msg->id === $lastId) id="latest" @endif>
                                    <div class="msg-meta">Kamu · {{ $msg->created_at->format('H:i') }}</div>
                                    <div class="msg-text">{{ $msg->content }}</div>
                                </div>
                            @else
                                <article class="msg-agent" @if($msg->id === $lastId) id="latest" tabindex="-1" @endif aria-label="Jawaban asisten">
                                    <div class="msg-meta">
                                        <strong>AEGIS</strong>
                                        <span>{{ $msg->created_at->format('H:i') }}</span>
                                        @unless ($llmFailed($msg))<span class="tag">{{ number_format($msg->token_count, 0, ',', '.') }} token</span>@endunless
                                        @if ($msg->toolExecutionLogs->isNotEmpty())<span class="tag">{{ $msg->toolExecutionLogs->count() }} alat dipakai</span>@endif
                                    </div>

                                    @if ($msg->toolExecutionLogs->isNotEmpty())
                                        <div class="tool-steps">
                                            <div class="tool-steps-title"><span>Yang dikerjakan asisten</span><span>tool_execution_logs</span></div>
                                            @foreach ($msg->toolExecutionLogs->sortBy('id') as $toolLog)
                                                @include('chat.partials.tool-log', ['toolLog' => $toolLog])
                                            @endforeach
                                        </div>
                                    @endif

                                    @if ($msg->reasoning)
                                        <details class="reasoning">
                                            <summary>Lihat cara berpikirnya</summary>
                                            <div class="rendered-report">{!! $md($msg->reasoning) !!}</div>
                                        </details>
                                    @endif

                                    @if ($llmFailed($msg))
                                        @include('chat.partials.llm-error', ['content' => $msg->content, 'question' => $question, 'isLatest' => $msg->id === $lastId])
                                    @else
                                        <div class="rendered-report">{!! $md($msg->content) !!}</div>
                                    @endif

                                    @include('chat.partials.fact-check', ['check' => $msg->claim_check])
                                    @if (is_array($msg->pending_action))
                                        @include('chat.partials.pending-action', ['action' => $msg->pending_action, 'message' => $msg, 'isLatest' => $msg->id === $lastId])
                                    @endif
                                </article>
                            @endif
                        @empty
                            <div class="empty" x-show="!pending">
                                <span class="empty-icon"><svg class="ico" aria-hidden="true"><use href="#i-shield"/></svg></span>
                                <strong>Ajukan pertanyaan pertamamu</strong>
                                <p>Pilih salah satu saran, atau tulis sendiri apa yang mau dicek.</p>
                                <div class="chips" aria-label="Saran pertanyaan">
                                    @foreach (\App\Support\ChatSuggestions::ALL as $prompt)
                                        <button type="button" class="chip" @click="$refs.input.value = @js($prompt); invalid = false; $refs.input.focus()">{{ $prompt }}</button>
                                    @endforeach
                                </div>
                            </div>
                        @endforelse
                    @include('chat.partials.live-turn')
                </div>
                </div>
            </section>

            <section class="composer" aria-label="Kirim pesan ke asisten">
                <div class="composer-inner">
                    @include('chat.partials.composer-form', ['action' => route('chat.message', $chatSession->id), 'withMode' => false])
                </div>
            </section>
        </div>
    </div>
</x-console-layout>
