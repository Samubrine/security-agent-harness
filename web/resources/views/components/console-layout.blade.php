@props(['title' => '', 'wide' => false])
@php
    use App\Models\SecurityAlert;
    use App\Support\AlertPresenter;
    use App\Support\LlmProfiles;

    $user = auth()->user();
    $activeModel = LlmProfiles::configFor($user)['model'] ?? config('agent.llm.model');
    $initials = collect(preg_split('/\s+/', trim(preg_replace('/\s*\(.*\)/', '', $user->name))))
        ->filter()->take(1)->map(fn ($p) => mb_strtoupper(mb_substr($p, 0, 1)))->implode('') ?: '?';

    // Items whose page does not exist yet stay out of the rail until their route is added.
    $rail = collect([
        ['route' => 'dashboard', 'match' => 'dashboard', 'label' => 'Beranda', 'icon' => 'i-home'],
        ['route' => 'alerts.index', 'match' => 'alerts.*', 'label' => 'Alert', 'icon' => 'i-shield'],
        ['route' => 'chat.index', 'match' => 'chat.*', 'label' => 'Asisten AI', 'icon' => 'i-chat'],
        ['route' => 'investigations.index', 'match' => 'investigations.*', 'label' => 'Investigasi', 'icon' => 'i-search'],
        ['route' => 'scans.index', 'match' => 'scans.*', 'label' => 'Scan', 'icon' => 'i-target'],
        ['route' => 'servers.index', 'match' => 'servers.*', 'label' => 'Server', 'icon' => 'i-server'],
    ])->filter(fn ($i) => Route::has($i['route']));
    $settings = ['route' => 'profile.edit', 'match' => 'profile.*', 'label' => 'Pengaturan', 'icon' => 'i-gear'];

    // The bell's dot: anything still waiting for the owner. Resolved alerts are skipped in SQL and
    // the rest are read in chunks only until the first open one.
    $hasOpen = SecurityAlert::whereBelongsTo($user)
        ->where(fn ($q) => $q->whereNull('owner_resolution')->orWhere('owner_resolution', SecurityAlert::MARKED_THREAT))
        ->lazyById(100)
        ->contains(fn ($a) => AlertPresenter::for($a)->needsAction());
@endphp
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
    <meta name="color-scheme" content="dark">
    <meta name="csrf-token" content="{{ csrf_token() }}">
    <title>{{ trim($title) !== '' ? trim($title).' · ' : '' }}AEGIS</title>
    <link rel="icon" href="/favicon.svg" type="image/svg+xml">
    <link rel="icon" href="/favicon.ico" sizes="48x48">
    @if ($wide)
        {{-- The chat list remembers open/closed on wide screens; applied before first paint so nothing jumps. --}}
        <script nonce="{{ $cspNonce ?? '' }}">try { if (localStorage.getItem('aegis-chat-list') === 'closed' || !matchMedia('(min-width: 900px)').matches) document.documentElement.classList.add('chat-list-closed') } catch (e) {}</script>
    @endif
    @include('partials.head-js')
    @vite(['resources/css/ui.css', 'resources/js/app.js'])
</head>
<body class="ui{{ $wide ? ' is-wide' : '' }}">
<svg width="0" height="0" style="position:absolute" aria-hidden="true">
    <symbol id="i-home" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M4 10.5 12 4l8 6.5V19a1 1 0 0 1-1 1h-4.5v-5.5h-5V20H5a1 1 0 0 1-1-1z"/></symbol>
    <symbol id="i-shield" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7.5 2.8v5.7c0 4.3-3 7.6-7.5 9.5-4.5-1.9-7.5-5.2-7.5-9.5V5.8z"/><circle cx="12" cy="11.5" r="2.2"/></symbol>
    <symbol id="i-target" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3.5"/><path d="M12 12l4.5-4.5"/></symbol>
    <symbol id="i-server" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4.5" width="16" height="6.5" rx="2"/><rect x="4" y="13" width="16" height="6.5" rx="2"/></symbol>
    <symbol id="i-gear" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="3"/><path d="M12 3v2.5M12 18.5V21M3 12h2.5M18.5 12H21M5.6 5.6l1.8 1.8M16.6 16.6l1.8 1.8M5.6 18.4l1.8-1.8M16.6 7.4l1.8-1.8"/></symbol>
    <symbol id="i-bell" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M6 16V11a6 6 0 0 1 12 0v5l1.5 2h-15z"/><path d="M10 20.5a2 2 0 0 0 4 0"/></symbol>
    <symbol id="i-check" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M6.5 12.5l3.5 3.5 7.5-8"/></symbol>
    <symbol id="i-alert" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M12 7v6M12 16.5v.01"/></symbol>
    <symbol id="i-minus" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M7.5 12h9"/></symbol>
    <symbol id="i-back" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M19 12H5M11 6l-6 6 6 6"/></symbol>
    <symbol id="i-up" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 19V5M6 11l6-6 6 6"/></symbol>
    <symbol id="i-close" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M6 6l12 12M18 6L6 18"/></symbol>
    <symbol id="i-chat" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M5 5.5h14a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1h-8l-4.5 3.5v-3.5H5a1 1 0 0 1-1-1v-9a1 1 0 0 1 1-1z"/><path d="M8.5 10.5h7M8.5 13h4"/></symbol>
    <symbol id="i-search" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="11" cy="11" r="6"/><path d="M15.5 15.5 20 20"/></symbol>
    <symbol id="i-plus" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M12 5v14M5 12h14"/></symbol>
    <symbol id="i-sidebar" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="5" width="16" height="14" rx="2"/><path d="M9.5 5v14"/></symbol>
    <symbol id="i-chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M7 10l5 5 5-5"/></symbol>
    <symbol id="i-warn" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4 21 19.5H3z"/><path d="M12 10v4M12 17v.01"/></symbol>
</svg>
<a class="skip-link" href="#main">Langsung ke isi</a>

<div class="shell">
    <header class="topbar">
        <a class="logo" href="{{ route('dashboard') }}">
            <svg class="logo-mark" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l7.5 2.8v5.7c0 4.3-3 7.6-7.5 9.5-4.5-1.9-7.5-5.2-7.5-9.5V5.8z" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/></svg>
            <span>AEGIS</span>
        </a>
        <div class="topbar-actions">
            <span class="agent-pill" title="Model bahasa yang dipakai asisten AI">
                <i class="agent-dot" aria-hidden="true"></i>
                <span class="agent-model">{{ $activeModel !== '' ? $activeModel : 'Model belum diatur' }}</span>
                <span class="sr-only" id="agent-status" role="status">Asisten siap</span>
            </span>
            <a class="round-btn" href="{{ route('alerts.index', ['status' => 'belum']) }}"
               aria-label="{{ $hasOpen ? 'Notifikasi: ada alert yang belum ditangani' : 'Notifikasi: tidak ada yang baru' }}">
                <svg class="ico" aria-hidden="true"><use href="#i-bell"/></svg>
                @if ($hasOpen)<i class="bell-dot" aria-hidden="true"></i>@endif
            </a>
            <div class="usermenu" x-data="{
                open: false,
                move(step) {
                    const items = [...$refs.menu.querySelectorAll('[role=menuitem]')];
                    if (!items.length) return;
                    const i = items.indexOf(document.activeElement);
                    items[(i + step + items.length) % items.length].focus();
                }
            }" @click.outside="open = false" @keydown.escape.window="if (open) { open = false; $refs.avatar.focus() }">
                <button type="button" class="avatar" x-ref="avatar" @click="open = !open"
                        @keydown.arrow-down.prevent="open = true; $nextTick(() => move(1))"
                        :aria-expanded="open" aria-haspopup="menu" aria-controls="user-menu">
                    {{ $initials }}<span class="sr-only">Menu akun {{ $user->name }}</span>
                </button>
                <div id="user-menu" class="menu" role="menu" x-ref="menu" x-show="open" x-cloak
                     @keydown.arrow-down.prevent="move(1)" @keydown.arrow-up.prevent="move(-1)">
                    <p class="menu-name">{{ $user->name }}<small>{{ $user->email }}</small></p>
                    <a role="menuitem" href="{{ route('profile.edit') }}">Pengaturan akun</a>
                    <form method="POST" action="{{ route('logout') }}">
                        @csrf
                        <button role="menuitem" type="submit">Keluar</button>
                    </form>
                </div>
            </div>
        </div>
    </header>

    <nav class="rail" aria-label="Menu utama">
        <ul>
            @foreach ($rail as $item)
                @php($active = request()->routeIs($item['match']))
                <li><a class="rail-item {{ $active ? 'is-active' : '' }}" href="{{ route($item['route']) }}" aria-label="{{ $item['label'] }}" @if ($active) aria-current="page" @endif>
                    <svg class="ico" aria-hidden="true"><use href="#{{ $item['icon'] }}"/></svg><span class="rail-label" aria-hidden="true">{{ $item['label'] }}</span>
                </a></li>
            @endforeach
        </ul>
        <span class="rail-sep" aria-hidden="true"></span>
        @php($active = request()->routeIs($settings['match']))
        <a class="rail-item rail-bottom {{ $active ? 'is-active' : '' }}" href="{{ route($settings['route']) }}" aria-label="{{ $settings['label'] }}" @if ($active) aria-current="page" @endif>
            <svg class="ico" aria-hidden="true"><use href="#{{ $settings['icon'] }}"/></svg><span class="rail-label" aria-hidden="true">{{ $settings['label'] }}</span>
        </a>
    </nav>

    <main id="main" tabindex="-1" class="page{{ $wide ? ' page-wide' : '' }}">
        @if (session('status') && ! request()->routeIs('profile.*'))
            <p class="flash" role="status">{{ session('status') }}</p>
        @endif
        @if (session('error'))
            <x-scan-refusal :message="session('error')" class="flash is-error" role="alert" />
        @endif
        {{ $slot }}
    </main>
</div>
{{ $scripts ?? '' }}
</body>
</html>
