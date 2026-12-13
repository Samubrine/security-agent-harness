@php
    use App\Http\Controllers\ServerController;
@endphp
<x-console-layout title="Server dan log">
    <div class="page-head">
        <div>
            <h1>Server dan log</h1>
            <p class="sub">AEGIS hanya memeriksa server yang terbukti milikmu.</p>
        </div>
    </div>

    <div class="kpis">
        <x-kpi-card :tone="$totals['verified'] > 0 ? 'teal' : 'neutral'" icon="i-check" label="Server terverifikasi" :value="$totals['verified']"
                    :chip="'dari '.$totals['servers'].' terdaftar'" />
        <x-kpi-card icon="i-server" label="Sumber log aktif" :value="$totals['sources']"
                    :chip="$totals['sources'] > 0 ? $totals['sourcesRecent'].' mengirim 24 jam terakhir' : 'belum ada'" />
        <x-kpi-card :tone="$totals['waiting'] > 0 ? 'amber' : 'neutral'" :icon="$totals['waiting'] > 0 ? 'i-alert' : 'i-minus'" label="Menunggu bukti" :value="$totals['waiting']"
                    :chip="$totals['firstWaiting'] ?? 'tidak ada'" />
    </div>

    <section class="panel" aria-labelledby="servers-title" x-data="verifyServer">
        <div class="panel-head"><h2 id="servers-title">Server terdaftar</h2></div>
        @if ($rows->isEmpty())
            <div class="empty">
                <strong>Belum ada server.</strong>
                Daftarkan server pertamamu di bawah. Setelah log-nya terhubung, alert dan skor keamanan mulai muncul.
            </div>
        @else
            <div class="table-wrap">
                <table class="rows">
                    <thead>
                        <tr><th scope="col">Nama</th><th scope="col">Alamat</th><th scope="col">Kepemilikan</th><th scope="col">Sumber log</th><th scope="col">Alert 7 hari</th><th scope="col">Aksi</th></tr>
                    </thead>
                    <tbody>
                        @foreach ($rows as ['server' => $s, 'tokens' => $tokens, 'lastLog' => $lastLog, 'alerts' => $alerts])
                            @php([$level, $ownLabel] = ServerController::ownership($s))
                            <tr>
                                <td class="event" data-label="Nama">{{ $s->name }}@if ($s->name !== $s->alias)<span class="status-reason mono">{{ $s->alias }}</span>@endif</td>
                                <td class="mono" data-label="Alamat">{{ $s->address }}</td>
                                <td data-label="Kepemilikan"><x-badge :level="$level" :label="$ownLabel" /></td>
                                <td class="cell-stack" data-label="Sumber log">
                                    @if ($tokens === 0)
                                        <span class="ip-none">Belum terhubung</span>
                                    @else
                                        <span class="status-text">{{ $tokens }} pengirim log</span>
                                        <span class="status-reason">{{ $lastLog ? 'terakhir mengirim '.$lastLog->diffForHumans() : 'belum pernah mengirim' }}</span>
                                    @endif
                                </td>
                                <td data-label="Alert 7 hari">{{ $alerts }}</td>
                                <td class="col-action">
                                    <div class="row-actions">
                                        @if ($s->verification_status !== 'verified')
                                            <button type="button" class="btn btn-ghost btn-sm needs-js" aria-haspopup="dialog" aria-label="Verifikasi {{ $s->name }}" data-verify="{{ $s->alias }}"
                                                    @click="open(@js(['id' => $s->id, 'alias' => $s->alias, 'address' => $s->address, 'kind' => $s->kind, 'verifyUrl' => route('api.v1.servers.verify', $s->id), 'challengeUrl' => route('servers.challenge', $s)]))">Verifikasi</button>
                                        @endif
                                        <a @class(['btn btn-sm', 'btn-primary' => $tokens === 0, 'btn-ghost' => $tokens > 0]) href="{{ route('servers.connect', $s) }}"
                                           aria-label="{{ $tokens === 0 ? 'Hubungkan log' : 'Atur log' }} {{ $s->name }}">{{ $tokens === 0 ? 'Hubungkan log' : 'Atur log' }}</a>
                                        <a class="btn btn-ghost btn-sm" href="{{ route('alerts.index', ['server' => $s->alias, 'waktu' => '7-hari']) }}" aria-label="Lihat alert {{ $s->name }}">Lihat alert</a>
                                    </div>
                                </td>
                            </tr>
                        @endforeach
                    </tbody>
                </table>
            </div>
            @include('servers.partials.verify-dialog')
        @endif
    </section>

    <div class="grid-2 servers-add">
        <section class="panel" aria-labelledby="add-title">
            <div class="panel-head">
                <div>
                    <h2 id="add-title">Tambah server</h2>
                    <p class="panel-sub">Pilih dari yang ditemukan AEGIS, atau tulis sendiri.</p>
                </div>
            </div>
            @include('servers.partials.add-form', ['candidates' => $candidates])
        </section>
        <section class="panel" aria-labelledby="log-title">
            <div class="panel-head"><h2 id="log-title">Cara menghubungkan log</h2></div>
            <ol class="how-steps">
                <li>Pilih log yang mau dibaca: login SSH, web server, atau container Docker.</li>
                <li>Buat token. Kamu diminta password, dan token hanya tampil sekali.</li>
                <li>Salin config collector dan jalankan di servermu.</li>
                <li>Kirim alert uji. Statusnya berubah jadi Aktif saat alert diterima.</li>
            </ol>
            @if ($next = $rows->first(fn ($r) => $r['tokens'] === 0))
                <a class="btn btn-primary" href="{{ route('servers.connect', $next['server']) }}">Hubungkan log {{ $next['server']->alias }}</a>
            @endif
        </section>
    </div>
</x-console-layout>
