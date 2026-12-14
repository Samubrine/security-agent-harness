@php
    $firstName = \Illuminate\Support\Str::before(trim(preg_replace('/\s*\(.*\)/', '', auth()->user()->name)), ' ');
    // Arriving from "Tanya AI" on another page (ChatSessionController::ask, POST then flashed):
    // the question plus what it is about, sent on load. Never read from the query string.
    $flash = session('ask');
    $ask = is_array($flash) && is_string($flash['question'] ?? null) ? $flash['question'] : '';
    $askMode = is_array($flash) && is_string($flash['mode'] ?? null) ? $flash['mode'] : null;
@endphp
<x-console-layout :wide="true">
    <x-slot name="title">Chat baru</x-slot>

    <div class="chat-shell" x-data="chatShell" :class="{ 'sidebar-closed': !open, 'is-ready': ready }">
        @include('chat.partials.sidebar', ['activeId' => null])

        <div class="chat-pane" x-data="agentChat" @if ($ask !== '') data-autosend @endif>
            @include('chat.partials.pane-bar')

            {{-- Before the first message: the greeting with the message box in the middle. --}}
            <section class="hello" x-show="!pending" aria-labelledby="hello-title">
                <h1 id="hello-title">Halo, {{ $firstName }}</h1>
                <p class="lead">Apa yang mau kita cek hari ini?</p>
                <div class="hello-compose">
                    @include('chat.partials.composer-form', ['action' => route('chat.store'), 'withMode' => true, 'prefill' => $ask, 'mode' => $askMode])
                </div>
                <div class="chips" aria-label="Saran pertanyaan">
                    @foreach (\App\Support\ChatSuggestions::ALL as $prompt)
                        <button type="button" class="chip" @click="$refs.input.value = @js($prompt); invalid = false; $refs.input.focus()">{{ $prompt }}</button>
                    @endforeach
                </div>
            </section>

            {{-- Once sent, the chat takes over while the agent works; the finished chat then opens. --}}
            <section class="chat-scroll" x-show="pending" x-cloak aria-label="Percakapan">
                <div class="thread"><div class="conversation">@include('chat.partials.live-turn')</div></div>
            </section>
        </div>
    </div>
</x-console-layout>
