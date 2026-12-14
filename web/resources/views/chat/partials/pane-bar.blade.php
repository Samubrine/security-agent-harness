{{-- Top of the chat: reopen the list when it is hidden, and what this chat is. --}}
<header class="pane-bar">
    {{-- Shown while the chat list is closed; slides in as the list slides out. --}}
    <div class="pane-reveal" :inert="open">
        <button type="button" class="round-btn" @click="toggle()" aria-controls="chat-sidebar" :aria-expanded="open" aria-label="Tampilkan daftar chat" title="Tampilkan daftar chat">
            <svg class="ico" aria-hidden="true"><use href="#i-sidebar"/></svg>
        </button>
        <a class="round-btn" href="{{ route('chat.index') }}" aria-label="Chat baru" title="Chat baru">
            <svg class="ico" aria-hidden="true"><use href="#i-plus"/></svg>
        </a>
    </div>
    @isset($chatSession)
        <h1 class="pane-title">{{ $chatSession->title }}</h1>
        <span class="badge" title="{{ \App\Support\ChatModes::hint($chatSession->agent_mode) }}">{{ \App\Support\ChatModes::label($chatSession->agent_mode) }}</span>
    @endisset
</header>
