{{-- Split auth layout (Masuk / Daftar mockups): form on the left, explanation panel on the right. --}}
@props(['title' => ''])
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="color-scheme" content="dark">
    <meta name="csrf-token" content="{{ csrf_token() }}">
    <title>{{ trim($title) !== '' ? trim($title).' · ' : '' }}AEGIS</title>
    <link rel="icon" href="/favicon.svg" type="image/svg+xml">
    @include('partials.head-js')
    @vite(['resources/css/ui.css', 'resources/js/app.js'])
</head>
<body class="ui auth">
    <div class="auth-side">
        <a class="logo" href="{{ route('home') }}">
            <svg class="logo-mark" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l7.5 2.8v5.7c0 4.3-3 7.6-7.5 9.5-4.5-1.9-7.5-5.2-7.5-9.5V5.8z" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/></svg>
            <span>AEGIS</span>
        </a>
        <main class="auth-form" id="main">{{ $slot }}</main>
        <p class="auth-foot">AEGIS, proyek PBKK Kelompok 6, Teknik Informatika ITS</p>
    </div>
    <aside class="auth-art">
        @isset($art)
            {{ $art }}
        @else
            <div class="framed" style="padding:40px"><span class="corner-b"></span>@include('partials.iso-art')</div>
            <p class="quote">Selagi kamu tidak di sini, AI terus membaca log dan menyaring yang aman.</p>
            <p class="quote-sub">Yang perlu kamu urus menunggu di daftar alert.</p>
        @endisset
    </aside>
</body>
</html>
