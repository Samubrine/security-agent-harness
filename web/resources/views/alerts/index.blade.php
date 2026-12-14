@php
    use App\Http\Controllers\AlertController;
    use App\Support\AlertPresenter;

    $windowLabel = mb_strtolower(AlertController::WINDOWS[$window]);
    $windowPhrase = $window === 'hari-ini' ? 'hari ini' : 'dalam '.$windowLabel;
    $filtering = array_filter($filters) !== [];
    $statusOptions = AlertPresenter::GROUP_LABELS;
    // "Diperiksa AI" only earns a pill while something is actually being checked.
    if (($counts['status'][AlertPresenter::GROUP_WORKING] ?? 0) === 0 && $filters['status'] !== AlertPresenter::GROUP_WORKING) {
        unset($statusOptions[AlertPresenter::GROUP_WORKING]);
    }
@endphp
<x-console-layout title="Daftar alert">
    <div class="page-head">
        <div>
            <h1>Daftar alert</h1>
            <p class="sub">
                @if ($totals['all'] === 0)
                    Belum ada alert {{ $windowPhrase }}.
                @else
                    {{ $totals['open'] }} belum ditangani dari {{ $totals['all'] }} alert {{ $windowPhrase }}.@if ($totals['filtered'] > 0) {{ $totals['filtered'] }} disaring AI, alasannya ada di kolom Status.@endif
                @endif
            </p>
        </div>
        <nav class="seg" aria-label="Rentang waktu">
            @foreach (AlertController::WINDOWS as $value => $text)
                <a href="{{ request()->url().'?'.http_build_query(request()->except(['page', 'waktu']) + ['waktu' => $value]) }}"
                   @class(['is-active' => $window === $value]) @if ($window === $value) aria-current="true" style="view-transition-name:seg-waktu" @endif>{{ $text }}</a>
            @endforeach
        </nav>
    </div>

    @if ($totals['all'] > 0)
        <div class="panel filters">
            <x-segmented name="risiko" label="Risiko" :options="AlertPresenter::RISK_LABELS" :current="$filters['risiko']"
                         :counts="$counts['risiko']" :total="array_sum($counts['risiko'])" />
            <x-segmented name="status" label="Status" :options="$statusOptions" :current="$filters['status']"
                         :counts="$counts['status']" :total="array_sum($counts['status'])" />
            @if ($servers->count() > 1)
                <x-segmented name="server" label="Server" :options="$servers->mapWithKeys(fn ($s) => [$s => $s])->all()" :current="$filters['server']"
                             :counts="$counts['server']" />
            @endif
        </div>
    @endif

    <section class="panel" aria-label="Alert">
        @if ($alerts->isEmpty())
            <div class="empty">
                @if ($filtering)
                    <strong>Tidak ada alert yang cocok dengan filter ini.</strong>
                    <a class="btn btn-sm" href="{{ route('alerts.index', ['waktu' => $window]) }}">Hapus filter</a>
                @elseif ($totals['all'] === 0 && $window !== '30-hari')
                    <strong>Tidak ada alert {{ $windowPhrase }}.</strong>
                    <a class="btn btn-sm" href="{{ route('alerts.index', ['waktu' => '30-hari']) }}">Lihat 30 hari</a>
                @else
                    <strong>Belum ada alert yang masuk.</strong>
                    Alert muncul di sini setelah SIEM di servermu mengirim kejadian pertama.
                @endif
            </div>
        @else
            <div class="table-wrap">
                <table class="rows">
                    <thead>
                        <tr><th scope="col">Waktu</th><th scope="col">Kejadian</th><th scope="col">Server</th><th scope="col">Dari IP</th><th scope="col">Risiko</th><th scope="col">Status</th><th scope="col">Aksi</th></tr>
                    </thead>
                    <tbody>
                        @foreach ($alerts as $p)
                            <tr>
                                <td data-label="Waktu">{{ $p->timeLabel() }}</td>
                                <td class="event" data-label="Kejadian"><a href="{{ route('alerts.show', $p->alert->id) }}">{{ $p->title() }}</a></td>
                                <td data-label="Server">{{ $p->host() }}</td>
                                <td data-label="Dari IP" @class(['ip-none' => ! $p->hasSourceIp()])>{{ $p->sourceIp() }}</td>
                                <td data-label="Risiko"><x-badge :level="$p->risk()" /></td>
                                <td class="cell-stack" data-label="Status">
                                    <span @class(['status-text', 'is-action' => $p->needsAction()])>{{ $p->statusLabel() }}</span>
                                    <span class="status-reason">{{ $p->reason() }}</span>
                                </td>
                                <td class="col-action">
                                    @if ($p->needsAction())
                                        <a class="btn btn-primary btn-sm" href="{{ route('alerts.show', $p->alert->id) }}" aria-label="Tangani: {{ $p->title() }}">Tangani</a>
                                    @else
                                        <a class="btn btn-ghost btn-sm" href="{{ route('alerts.show', $p->alert->id) }}" aria-label="Lihat: {{ $p->title() }}">Lihat</a>
                                    @endif
                                </td>
                            </tr>
                        @endforeach
                    </tbody>
                </table>
            </div>
            <div class="pager">
                <span>Menampilkan {{ $alerts->count() }} dari {{ $alerts->total() }} alert</span>
                @if ($alerts->hasPages())
                    <nav aria-label="Halaman">
                        @if ($alerts->onFirstPage())
                            <span class="btn btn-ghost" aria-disabled="true">Sebelumnya</span>
                        @else
                            <a class="btn btn-ghost" href="{{ $alerts->previousPageUrl() }}" rel="prev">Sebelumnya</a>
                        @endif
                        @if ($alerts->hasMorePages())
                            <a class="btn" href="{{ $alerts->nextPageUrl() }}" rel="next">Berikutnya</a>
                        @else
                            <span class="btn btn-ghost" aria-disabled="true">Berikutnya</span>
                        @endif
                    </nav>
                @endif
            </div>
        @endif
    </section>
</x-console-layout>
