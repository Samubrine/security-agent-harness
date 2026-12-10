@php
    $firstName = \Illuminate\Support\Str::before(trim(preg_replace('/\s*\(.*\)/', '', auth()->user()->name)), ' ');
@endphp
<x-app-layout>
    <x-slot name="title">New chat</x-slot>
    <x-slot name="chatShell">1</x-slot>

    <div class="chat-shell" x-data="chatShell" :class="{ 'sidebar-closed': !open, 'is-ready': ready }">
        @include('chat.partials.sidebar', ['activeId' => null])

        <div class="chat-pane" x-data="agentChat">
            @include('chat.partials.pane-bar')

            {{-- Before the first message: the greeting with the message box in the middle. --}}
            <section class="hello" x-show="!pending" aria-labelledby="hello-title">
                <h1 id="hello-title">Hello, {{ $firstName }}</h1>
                <p class="lead">What should we check today?</p>
                <div class="hello-compose">
                    @include('chat.partials.composer-form', ['action' => route('chat.store'), 'withMode' => true])
                </div>
                <div class="chips" aria-label="Suggested questions">
                    @foreach ([
                        'Is lab-web-01 safe? Check it and explain the most serious risks.',
                        'Was Tomcat on lab-web-01 really patched? Check against the asset inventory.',
                        'Analyse lab-logs. Did someone break in?',
                    ] as $prompt)
                        <button type="button" class="button small" @click="$refs.input.value = @js($prompt); invalid = false; $refs.input.focus()">{{ $prompt }}</button>
                    @endforeach
                </div>
            </section>

            {{-- Once sent, the chat takes over while the agent works; the finished chat then opens. --}}
            <section class="chat-scroll" x-show="pending" x-cloak aria-label="Conversation">
                <div class="thread"><div class="conversation">@include('chat.partials.live-turn')</div></div>
            </section>
        </div>
    </div>
</x-app-layout>
