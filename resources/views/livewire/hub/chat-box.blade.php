<section class="hub-chat" aria-label="Chat">
    <div class="hub-head">
        <h2 title="{{ $session?->title }}">{{ $session?->title ?? 'New conversation' }}</h2>
    </div>

    {{-- Keeps the newest message in view, including while an answer is streaming in. --}}
    <div class="hub-thread" aria-live="polite" x-data
        x-init="const bottom = () => $el.scrollTop = $el.scrollHeight; new MutationObserver(bottom).observe($el, { childList: true, subtree: true, characterData: true, attributes: true }); bottom()">
        @forelse ($session?->chatMessages ?? [] as $message)
            <article class="hub-msg hub-msg-{{ $message->role }}" wire:key="message-{{ $message->id }}">
                <header>{{ $message->role === 'user' ? 'You' : 'AEGIS' }} · {{ $message->created_at->format('H:i') }}@if ($message->model_used) · {{ $message->model_used }}@endif</header>
                <p class="hub-text">{{ $message->content }}</p>
            </article>
        @empty
            <p class="hub-none" wire:loading.remove wire:target="send">Ask a security question to start. Code in the answer appears in the panel on the right.</p>
        @endforelse

        <div class="hub-pending" wire:loading.flex wire:target="send">
            <article class="hub-msg hub-msg-user">
                <header>You</header>
                <p class="hub-text" wire:stream="pending-prompt"></p>
            </article>
            <article class="hub-msg hub-msg-assistant">
                <header>AEGIS is answering…</header>
                <p class="hub-text hub-typing" wire:stream="answer"></p>
            </article>
        </div>
    </div>

    @if ($error)
        <p class="hub-error" role="alert">{{ $error }}</p>
    @endif

    <form class="hub-form" wire:submit="send">
        <label class="sr-only" for="hub-prompt">Message</label>
        {{-- While sending, the box looks empty (the prompt is already in the thread). The value
             itself is cleared by the server once saved, so a refused message is not lost. --}}
        <textarea id="hub-prompt" rows="3" wire:model.live.debounce.150ms="prompt" placeholder="Ask AEGIS, e.g. how do I harden SSH?"
            wire:loading.class="is-sending" wire:target="send"
            aria-describedby="hub-counter" @error('prompt') aria-invalid="true" @enderror
            x-data @keydown.enter="if (! $event.shiftKey && ! $event.isComposing) { $event.preventDefault(); if (! $el.readOnly) $el.form.requestSubmit() }"></textarea>
        @error('prompt')<p class="hub-error" role="alert">{{ $message }}</p>@enderror
        <div class="hub-form-foot">
            <span id="hub-counter" class="hub-counter {{ $remaining < 0 ? 'is-over' : '' }}">{{ $remaining }} characters left</span>
            <button type="submit" class="button primary" wire:loading.attr="disabled" wire:target="send">
                <span wire:loading.remove wire:target="send">Send</span>
                <span class="hub-busy" wire:loading.inline-flex wire:target="send"><i class="hub-spinner" aria-hidden="true"></i>Sending</span>
            </button>
        </div>
    </form>
</section>
