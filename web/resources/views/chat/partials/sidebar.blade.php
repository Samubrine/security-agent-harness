{{-- Chat list: slides open and closed; "New chat" opens the greeting. $sidebarSessions, $activeId (null on a new chat). --}}
<aside class="chat-sidebar" id="chat-sidebar" aria-label="Chats" :inert="!open">
    <div class="sidebar-inner">
        <div class="sidebar-head">
            <button type="button" class="icon-btn" @click="toggle()" aria-controls="chat-sidebar" :aria-expanded="open" aria-label="Hide chat list" title="Hide chat list">
                <svg class="icon" aria-hidden="true"><use href="#i-sidebar"/></svg>
            </button>
            <a class="button small new-chat-btn" href="{{ route('chat.index') }}" @if(! $activeId) aria-current="page" @endif>
                <svg class="icon" aria-hidden="true"><use href="#i-plus"/></svg>New chat
            </a>
        </div>
        <nav class="sidebar-list" aria-label="Previous chats">
            @forelse ($sidebarSessions as $s)
                @if ($loop->first || $s->updated_at->isToday() !== $sidebarSessions[$loop->index - 1]->updated_at->isToday())
                    <p class="sidebar-group">{{ $s->updated_at->isToday() ? 'Today' : 'Earlier' }}</p>
                @endif
                <a class="sidebar-item {{ $s->id === $activeId ? 'active' : '' }}" href="{{ route('chat.show', $s->id) }}" title="{{ $s->title }}" @if($s->id === $activeId) aria-current="page" @endif>{{ $s->title }}</a>
            @empty
                <p class="sidebar-empty">No chats yet. Your conversations will show up here.</p>
            @endforelse
        </nav>
    </div>
</aside>
<div class="sidebar-scrim" @click="toggle()" aria-hidden="true"></div>
