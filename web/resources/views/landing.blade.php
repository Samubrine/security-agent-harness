@php
    $signedIn = auth()->check();
    $skills = [
        ['Port scan', 'i-scan', 'Finds open services on a lab host and checks their versions against known CVEs.', ['One host at a time', 'Versions matched against NVD data', 'Signed scope only']],
        ['Log analysis', 'i-log', 'Reads a log source for brute force, unusual sign-ins and reconnaissance.', ['Failed-login bursts', 'Suspicious sign-ins', 'Evidence kept per line']],
        ['Version check', 'i-link', 'Compares what the scan sees with what the asset inventory says is installed.', ['Two independent sources', 'Conflicts are flagged', 'Inventory call needs your approval']],
    ];
    $steps = [
        ['Ask in your own words', 'Type a question like "Is lab-web-01 safe?" in English or Indonesian. No commands to learn.'],
        ['The agent picks the checks', 'It decides which scans and lookups it needs. The harness only runs what the signed lab scope allows, and asks you before anything risky.'],
        ['You get answers with evidence', 'Every tool call is logged with its output, and the answer is checked against that evidence before you see it.'],
    ];
@endphp
<!DOCTYPE html>
<html lang="{{ str_replace('_', '-', app()->getLocale()) }}">
<head>
    @include('layouts.partials.head', ['title' => 'Agentic security investigation'])
</head>
<body class="landing">
@include('layouts.partials.icons')

<header class="topnav">
    <div class="topnav-inner">
        <a class="brand" href="{{ route('home') }}" aria-label="AEGIS home">
            <svg class="brand-mark" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2.5l8 3v6.2c0 4.4-3.1 8-8 9.8-4.9-1.8-8-5.4-8-9.8V5.5z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/><path d="M8.5 12l2.5 2.5 4.5-5" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>
            <span>AEGIS</span>
        </a>
        <nav class="topnav-links" aria-label="Sections">
            <a class="toplink" href="#how">How it works</a>
            <a class="toplink" href="#skills">What it checks</a>
        </nav>
        <div class="topnav-actions">
            <button type="button" class="icon-btn" id="theme-toggle" aria-label="Switch to light theme" title="Switch theme">
                <svg class="icon icon-sun" aria-hidden="true"><use href="#i-sun"/></svg>
                <svg class="icon icon-moon" aria-hidden="true"><use href="#i-moon"/></svg>
            </button>
            @if ($signedIn)
                <a class="button primary small" href="{{ route('chat.index') }}">Open the agent</a>
            @else
                <a class="button small" href="{{ route('login') }}">Log in</a>
                <a class="button primary small" href="{{ route('register') }}">Sign up</a>
            @endif
        </div>
    </div>
</header>

<div class="frame">
    <main id="main">
        <section class="hero" aria-labelledby="hero-title">
            <div class="hero-copy">
                <p class="eyebrow">Agentic security investigation</p>
                <h1 id="hero-title">Is your lab safe?</h1>
                <p class="lead">Ask in your own words. The AEGIS agent picks the right checks, runs only what the signed lab scope allows, and answers from the evidence it collected.</p>
                <div class="actions">
                    @if ($signedIn)
                        <a class="button primary" href="{{ route('chat.index') }}">Open the agent</a>
                        <a class="button" href="{{ route('investigations.index') }}">Investigations</a>
                    @else
                        <a class="button primary" href="{{ route('register') }}">Get started</a>
                        <a class="button" href="{{ route('login') }}">Log in</a>
                    @endif
                </div>
            </div>
            <div class="hero-visual" aria-hidden="true">
                @include('partials.shield-art')
            </div>
        </section>

        <section class="landing-section" id="how" aria-labelledby="how-title">
            <div class="section-intro">
                <p class="eyebrow">How it works</p>
                <h2 id="how-title">The model decides what it needs. The harness decides what is allowed.</h2>
            </div>
            <ol class="how-steps">
                @foreach ($steps as [$stepTitle, $stepText])
                    <li>
                        <span class="how-num" aria-hidden="true">{{ $loop->iteration }}</span>
                        <h3>{{ $stepTitle }}</h3>
                        <p>{{ $stepText }}</p>
                    </li>
                @endforeach
            </ol>
        </section>

        <section class="landing-section" id="skills" aria-labelledby="skills-title">
            <div class="section-intro">
                <p class="eyebrow">What it checks</p>
                <h2 id="skills-title">Three investigation skills, run inside a signed lab scope</h2>
            </div>
            <div class="cells">
                @foreach ($skills as [$skillTitle, $skillIcon, $skillText, $skillPoints])
                    <article class="cell">
                        <span class="icon-tile"><svg class="icon" aria-hidden="true"><use href="#{{ $skillIcon }}"/></svg></span>
                        <h3>{{ $skillTitle }}</h3>
                        <p>{{ $skillText }}</p>
                        <ul class="checklist">
                            @foreach ($skillPoints as $point)<li><svg class="icon" aria-hidden="true"><use href="#i-check"/></svg>{{ $point }}</li>@endforeach
                        </ul>
                    </article>
                @endforeach
            </div>
        </section>

        <section class="landing-cta" aria-labelledby="cta-title">
            <h2 id="cta-title">Ask your first question</h2>
            <p class="lead">Checks only ever run against the signed lab scope.</p>
            <div class="actions">
                @if ($signedIn)
                    <a class="button primary" href="{{ route('chat.index') }}">Open the agent</a>
                @else
                    <a class="button primary" href="{{ route('register') }}">Create an account</a>
                    <a class="button" href="{{ route('login') }}">Log in</a>
                @endif
            </div>
        </section>

        <footer class="legal"><span>AEGIS · Agentic Security Investigation System</span><span>Kelompok 6 · PBKK</span></footer>
    </main>
</div>
</body>
</html>
