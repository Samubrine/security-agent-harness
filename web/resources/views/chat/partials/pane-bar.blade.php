{{-- Top of the chat: reopen the list when it is hidden, and what this chat is. --}}
<header class="pane-bar">
    {{-- Shown while the chat list is closed; slides in as the list slides out. --}}
    <div class="pane-reveal" :inert="open">
        <button type="button" class="icon-btn" @click="toggle()" aria-controls="chat-sidebar" :aria-expanded="open" aria-label="Show chat list" title="Show chat list">
            <svg class="icon" aria-hidden="true"><use href="#i-sidebar"/></svg>
        </button>
        <a class="icon-btn" href="{{ route('chat.index') }}" aria-label="New chat" title="New chat">
            <svg class="icon" aria-hidden="true"><use href="#i-plus"/></svg>
        </a>
    </div>
    @isset($chatSession)
        <h1 class="pane-title">{{ $chatSession->title }}</h1>
        <span class="badge" title="{{ \App\Models\ChatSession::MODES[$chatSession->agent_mode][1] ?? '' }}">{{ \App\Models\ChatSession::MODES[$chatSession->agent_mode][0] ?? $chatSession->agent_mode }}</span>
    @endisset
</header>
