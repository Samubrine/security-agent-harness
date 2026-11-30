<aside class="hub-sidebar" aria-label="Your conversations">
    <div class="hub-head">
        <h2>Conversations</h2>
        <button type="button" class="button small primary" wire:click="newChat" wire:loading.attr="disabled" wire:target="newChat">New chat</button>
    </div>
    <ul class="hub-sessions">
        @forelse ($sessions as $session)
            <li wire:key="session-{{ $session->id }}">
                <button type="button" class="hub-session {{ $session->id === $activeId ? 'is-active' : '' }}"
                    wire:click="select({{ $session->id }})" @if ($session->id === $activeId) aria-current="true" @endif>
                    <span class="hub-session-title">{{ $session->title }}</span>
                    <small>{{ $session->chat_messages_count }} {{ \Illuminate\Support\Str::plural('message', $session->chat_messages_count) }} · {{ $session->updated_at->diffForHumans(short: true) }}</small>
                </button>
            </li>
        @empty
            <li class="hub-none">No conversations yet.</li>
        @endforelse
    </ul>
</aside>
