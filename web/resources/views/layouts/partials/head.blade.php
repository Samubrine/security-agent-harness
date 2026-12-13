<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="csrf-token" content="{{ csrf_token() }}">
<title>{{ isset($title) && trim($title) !== '' ? trim($title).' — ' : '' }}AEGIS</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="icon" href="/favicon.ico" sizes="48x48">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<script nonce="{{ $cspNonce ?? '' }}">
    // Apply the saved theme before first paint (same key as the original dashboard). The design is
    // dark-first, so a first visit gets dark unless the person chose light.
    (function () {
        var choice = 'dark';
        try { choice = localStorage.getItem('aegis-theme') || 'dark'; } catch (e) {}
        var dark = choice !== 'light' && (choice !== 'system' || window.matchMedia('(prefers-color-scheme: dark)').matches);
        document.documentElement.dataset.theme = dark ? 'dark' : 'light';
        document.documentElement.classList.add('js');
        // Chat list: closed on phones, otherwise as the person last left it.
        var list = null;
        try { list = localStorage.getItem('aegis-chat-list'); } catch (e) {}
        if (list === 'closed' || !window.matchMedia('(min-width: 900px)').matches) document.documentElement.classList.add('chat-list-closed');
    })();
</script>
@vite(['resources/css/app.css', 'resources/css/aegis.css', 'resources/js/app.js'])
