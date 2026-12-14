{{-- Pemakaian pertama (design.md §5): Beranda for an owner with no server sending logs yet.
     $serverDone, $logDone: which of the first two steps are behind them. --}}
@php
    $now = ! $serverDone ? 1 : (! $logDone ? 2 : 3);
    $steps = [
        1 => ['Daftarkan server', 'Server yang ingin kamu jaga. Bisa VPS, server kampus, atau komputer lab.', $serverDone],
        2 => ['Hubungkan log', 'Pilih log yang mau dibaca, buat token, lalu salin config collector ke servermu.', $logDone],
        3 => ['Tunggu alert pertama', 'AI menyaring yang aman dan menjelaskan sisanya dalam bahasa biasa. Tidak perlu kamu jalankan.', false],
    ];
@endphp
<x-console-layout title="Beranda">
    <div class="page-head">
        <div>
            <h1>Selamat datang, {{ $firstName }}</h1>
            <p class="sub">Tiga langkah, sekitar 5 menit. Setelah itu AEGIS mulai menjaga servermu.</p>
        </div>
    </div>

    <div class="welcome">
        <section class="aicard welcome-steps" aria-labelledby="welcome-step">
            <span class="ai-label" id="welcome-step">Langkah {{ $now }} dari 3</span>
            <ol>
                @foreach ($steps as $n => [$title, $text, $done])
                    <li @class(['is-done' => $done, 'is-now' => $n === $now]) @if ($n === $now) aria-current="step" @endif>
                        <span class="welcome-mark" aria-hidden="true">@if ($done)<svg class="ico"><use href="#i-check"/></svg>@else{{ $n }}@endif</span>
                        <div>
                            <strong>{{ $title }}@if ($done)<span class="sr-only"> (selesai)</span>@endif</strong>
                            <p>{{ $text }}</p>
                            @if ($n === $now && $n === 1)
                                <div class="welcome-form">@include('servers.partials.add-form', ['candidates' => $candidates])</div>
                            @elseif ($n === $now && $n === 2)
                                <a class="btn btn-primary welcome-cta" href="{{ route('servers.connect', $server) }}">Hubungkan log {{ $server->alias }}</a>
                            @endif
                        </div>
                    </li>
                @endforeach
            </ol>
            <a class="link" href="{{ route('servers.index') }}">Lihat Server dan log ›</a>
        </section>

        <aside class="welcome-later" aria-label="Yang muncul nanti">
            <p>Setelah log pertama masuk, di sini akan muncul</p>
            @foreach (['Skor keamanan', 'Hal yang perlu kamu urus', 'Ringkasan AI'] as $later)
                <div class="later-card"><span>{{ $later }}</span><i aria-hidden="true">—</i></div>
            @endforeach
        </aside>
    </div>
</x-console-layout>
