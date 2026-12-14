{{-- Chat list: slides open and closed; "New chat" opens the greeting. $sidebarSessions, $activeId (null on a new chat). --}}
<aside class="chat-sidebar" id="chat-sidebar" aria-label="Daftar chat" :inert="!open">
    <div class="sidebar-inner">
        <div class="sidebar-head">
            <button type="button" class="round-btn" @click="toggle()" aria-controls="chat-sidebar" :aria-expanded="open" aria-label="Sembunyikan daftar chat" title="Sembunyikan daftar chat">
                <svg class="ico" aria-hidden="true"><use href="#i-sidebar"/></svg>
            </button>
            <a class="btn btn-sm new-chat-btn" href="{{ route('chat.index') }}" @if(! $activeId) aria-current="page" @endif>
                <svg class="ico" aria-hidden="true"><use href="#i-plus"/></svg>Chat baru
            </a>
        </div>
        <nav class="sidebar-list" aria-label="Chat sebelumnya">
            @forelse ($sidebarSessions as $s)
                @if ($loop->first || $s->updated_at->isToday() !== $sidebarSessions[$loop->index - 1]->updated_at->isToday())
                    <p class="sidebar-group">{{ $s->updated_at->isToday() ? 'Hari ini' : 'Sebelumnya' }}</p>
                @endif
                <a class="sidebar-item {{ $s->id === $activeId ? 'active' : '' }}" href="{{ route('chat.show', $s->id) }}" title="{{ $s->title }}" @if($s->id === $activeId) aria-current="page" @endif>{{ $s->title }}</a>
            @empty
                <p class="sidebar-empty">Belum ada chat. Percakapanmu akan muncul di sini.</p>
            @endforelse
        </nav>
    </div>
</aside>
<div class="sidebar-scrim" @click="toggle()" aria-hidden="true"></div>
