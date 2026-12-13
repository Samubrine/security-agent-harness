@php
    use App\Http\Controllers\AlertController;
    use App\Models\SecurityAlert;

    $windowLabel = mb_strtolower(AlertController::WINDOWS[$window]);
    $windowPhrase = $window === 'hari-ini' ? 'hari ini' : $windowLabel.' terakhir';
    $list = fn (array $q = []) => route('alerts.index', ['waktu' => $window] + $q);

    $summary = match (true) {
        $totals['all'] === 0 => 'Belum ada alert '.$windowPhrase.'. AEGIS tetap membaca log servermu dan memberi tahu kalau ada yang perlu kamu urus.',
        $totals['open'] === 0 => 'Dari '.$totals['all'].' alert '.$windowPhrase.', '.$totals['filtered'].' dinilai aman dan disaring AI. Tidak ada yang perlu kamu urus sekarang.',
        default => 'Dari '.$totals['all'].' alert '.$windowPhrase.', '.$totals['filtered'].' dinilai aman dan disaring AI. Tinggal '.$totals['open'].' hal di bawah ini, mulai dari yang risikonya paling tinggi.',
    };

    // Jenis serangan: a half donut drawn on a path of length 100, so each percent is one unit.
    $gap = 1.2;
    $start = 0;
    $segments = [];
    foreach ($attacks as $row) {
        $segments[] = $row + ['dash' => max(0.5, $row['percent'] - (count($attacks) > 1 ? $gap : 0)), 'offset' => $start + (count($attacks) > 1 ? $gap / 2 : 0)];
        $start += $row['percent'];
    }
    // Hover targets: browsers hit-test a stroke along the whole path and ignore the dash pattern,
    // so each segment also gets an invisible arc covering only its own share of the half circle.
    $arcPoint = fn (float $pct) => sprintf('%.2f %.2f', 120 - 100 * cos(M_PI * $pct / 100), 120 - 100 * sin(M_PI * $pct / 100));
    $from = 0;
    foreach ($segments as $n => $seg) {
        $segments[$n]['hit'] = 'M'.$arcPoint($from).' A100 100 0 0 1 '.$arcPoint($from + $seg['percent']);
        $from += $seg['percent'];
    }
    $attackText = collect($attacks)->map(fn ($r) => $r['label'].' '.$r['percent'].'%')->implode(', ');
@endphp
<x-console-layout title="Beranda">
    <div class="page-head">
        <div>
            <h1>{{ $greeting }}, {{ $firstName }}</h1>
            <p class="sub">
                @if ($totals['open'] > 0)
                    {{ $totals['open'] }} hal perlu kamu urus.@if ($totals['filtered'] > 0) Sisanya sudah disaring AI.@endif
                @else
                    Tidak ada yang perlu kamu urus {{ $window === 'hari-ini' ? 'hari ini' : 'dalam '.$windowLabel }}.
                @endif
            </p>
        </div>
        <nav class="seg" aria-label="Rentang waktu">
            @foreach (AlertController::WINDOWS as $value => $text)
                <a href="{{ route('dashboard', ['waktu' => $value]) }}"
                   @class(['is-active' => $window === $value]) @if ($window === $value) aria-current="true" style="view-transition-name:seg-waktu" @endif>{{ $text }}</a>
            @endforeach
        </nav>
    </div>

    <div class="kpis">
        {{-- Computed by App\Support\SecurityScore from the owner's open alerts right now. --}}
        <div class="kpi score {{ $score->hasValue() ? 'is-'.$score->grade() : 'is-empty' }}">
            <div class="kpi-label">
                <span class="kpi-icon" aria-hidden="true"><svg class="ico"><use href="#i-shield"/></svg></span>Skor keamanan
                @if ($score->hasValue())
                    <details class="score-why" x-data @click.outside="$el.open = false" @keydown.escape="$el.open = false">
                        <summary>Rincian</summary>
                        <div class="score-pop">
                            <p>Mulai dari 100, dikurangi untuk yang masih menunggumu:</p>
                            @forelse ($score->deductions as $d)
                                <div class="score-line"><span>{{ $d['label'] }}</span><b>−{{ $d['points'] }}</b></div>
                            @empty
                                <div class="score-line"><span>Tidak ada yang menunggumu</span><b>0</b></div>
                            @endforelse
                            <small>Skor naik lagi begitu alert ditangani.</small>
                        </div>
                    </details>
                @endif
            </div>
            @if ($score->hasValue())
                <div class="score-row">
                    <span class="kpi-value"><span data-count="{{ $score->value }}">{{ $score->value }}</span><small>/100</small></span>
                    <span class="score-grade">{{ $score->gradeLabel() }}</span>
                </div>
                <div class="score-bar" role="img" aria-label="Skor keamanan {{ $score->value }} dari 100, kategori {{ strtolower($score->gradeLabel()) }}">
                    <span class="score-fill" style="width:{{ $score->value }}%"></span>
                    <i style="left:60%"></i><i style="left:80%"></i>
                </div>
                <div class="score-scale" aria-hidden="true"><span>Buruk</span><span style="left:60%">60</span><span style="left:80%">80</span><span>Baik</span></div>
            @else
                <div class="score-row"><span class="kpi-value">–</span></div>
                <p class="score-empty">Skor muncul setelah server pertamamu terhubung dan mengirim log.</p>
            @endif
        </div>
        <x-kpi-card :tone="$totals['high'] > 0 ? 'red' : 'neutral'" icon="i-alert" label="Tinggi, belum ditangani" :value="$totals['high']"
                    chip="Lihat ›" :href="$list(['status' => 'belum', 'risiko' => 'tinggi'])" />
        <x-kpi-card :tone="$totals['medium'] > 0 ? 'amber' : 'neutral'" icon="i-alert" label="Sedang, belum ditangani" :value="$totals['medium']"
                    chip="Lihat ›" :href="$list(['status' => 'belum', 'risiko' => 'sedang'])" />
        <x-kpi-card tone="teal" icon="i-check" label="Disaring AI" :value="$totals['filtered']"
                    chip="Lihat alasannya ›" :href="$list(['status' => 'disaring'])" />
    </div>

    <div class="grid-2 dash-charts">
        <section class="panel" aria-labelledby="activity-title">
            <h2 id="activity-title" class="chart-title">Aktivitas serangan, {{ $windowLabel }}</h2>
            <p class="chart-total"><strong data-count="{{ $activity['total'] }}">{{ number_format($activity['total'], 0, ',', '.') }}</strong> alert masuk</p>
            <div class="bars" role="img"
                 aria-label="Jumlah alert per {{ $window === 'hari-ini' ? '4 jam' : 'hari' }}: {{ collect($activity['bars'])->map(fn ($b) => ($b['label'] ?: '·').' '.$b['count'])->implode(', ') }}">
                <div class="bars-axis" aria-hidden="true"><span>{{ $activity['max'] }}</span><span>{{ $activity['half'] }}</span><span>0</span></div>
                <div class="bars-plot" style="--n:{{ count($activity['bars']) }}">
                    @foreach ($activity['bars'] as $bar)
                        <div class="bar-col" style="--i:{{ $loop->index }}">
                            <div class="bar-slot">
                                <div @class(['bar', 'is-peak' => $bar['peak']]) style="height:{{ round($bar['count'] / $activity['max'] * 100, 1) }}%">
                                    @if ($bar['peak'])<span class="bar-pill">Puncak {{ $bar['count'] }}</span>@endif
                                    <span class="bar-tip" aria-hidden="true">{{ $bar['tip'] }} · <strong>{{ $bar['count'] }}</strong> alert</span>
                                </div>
                            </div>
                            <span class="bar-label" aria-hidden="true">{{ $bar['label'] }}</span>
                        </div>
                    @endforeach
                </div>
            </div>
        </section>

        <section class="panel" aria-labelledby="attack-title">
            <div class="chart-head">
                <span class="kpi-icon" aria-hidden="true"><svg class="ico"><use href="#i-target"/></svg></span>
                <h2 id="attack-title">Jenis serangan</h2>
            </div>
            @if ($attacks === [])
                <div class="empty">Belum ada serangan {{ $windowPhrase }}.</div>
            @else
                {{-- Hovering a segment or its legend row highlights both and shows its share in the middle. --}}
                <div class="donut-body" x-data="{ on: null }" :class="{ 'has-on': on }">
                <figure class="donut" role="img" aria-label="Total {{ $totals['all'] }} alert: {{ $attackText }}">
                    <svg viewBox="0 0 240 132" aria-hidden="true">
                        <defs>
                            <linearGradient id="g-ssh" x1="0" x2="1"><stop offset="0" stop-color="#1D4ED8"/><stop offset="1" stop-color="#93C5FD"/></linearGradient>
                            <linearGradient id="g-port" x1="0" x2="1"><stop offset="0" stop-color="#C4B5FD"/><stop offset="1" stop-color="#7C3AED"/></linearGradient>
                            <linearGradient id="g-web" x1="0" x2="1"><stop offset="0" stop-color="#CBD5E1"/><stop offset="1" stop-color="#64748B"/></linearGradient>
                            <linearGradient id="g-lainnya" x1="0" x2="1"><stop offset="0" stop-color="#78716C"/><stop offset="1" stop-color="#44403C"/></linearGradient>
                        </defs>
                        @foreach ($segments as $s)
                            <path :class="{ 'is-on': on === '{{ $s['key'] }}', 'is-off': on && on !== '{{ $s['key'] }}' }"
                                  d="M20 120 A100 100 0 0 1 220 120" pathLength="100" fill="none" stroke="url(#g-{{ $s['key'] }})" stroke-width="24"
                                  stroke-dasharray="{{ $s['dash'] }} 200" stroke-dashoffset="{{ -$s['offset'] }}"
                                  style="--len:{{ round($s['dash'] * 10) }}ms; --at:{{ round($s['offset'] * 10) }}ms"/>
                        @endforeach
                        @foreach ($segments as $s)
                            <path class="donut-hit" d="{{ $s['hit'] }}" fill="none" stroke="transparent" stroke-width="34"
                                  @mouseenter="on = '{{ $s['key'] }}'" @mouseleave="on = null"/>
                        @endforeach
                    </svg>
                    <figcaption>
                        <span class="cap" x-show="on === null"><small>Total alert</small><strong data-count="{{ $totals['all'] }}">{{ $totals['all'] }}</strong></span>
                        @foreach ($attacks as $row)
                            <span class="cap" x-show="on === '{{ $row['key'] }}'" x-cloak><small>{{ $row['label'] }}</small><strong>{{ $row['percent'] }}%</strong><em>{{ $row['count'] }} alert</em></span>
                        @endforeach
                    </figcaption>
                </figure>
                <ul class="legend">
                    @foreach ($attacks as $row)
                        <li tabindex="0" @mouseenter="on = '{{ $row['key'] }}'" @mouseleave="on = null" @focus="on = '{{ $row['key'] }}'" @blur="on = null"
                            :class="{ 'is-on': on === '{{ $row['key'] }}', 'is-off': on && on !== '{{ $row['key'] }}' }"
                            aria-label="{{ $row['label'] }}: {{ $row['count'] }} alert, {{ $row['percent'] }}%"><i class="sw sw-{{ $row['key'] }}" aria-hidden="true"></i>{{ $row['label'] }}<span>{{ $row['percent'] }}%</span></li>
                    @endforeach
                </ul>
                </div>
            @endif
        </section>
    </div>

    <x-ai-summary :text="$summary">
        @if ($tasks->isNotEmpty())
            <ul class="tasks" aria-label="Yang perlu kamu urus">
                @foreach ($tasks as ['alert' => $p, 'count' => $count, 'gain' => $gain])
                    <li class="task">
                        <x-badge :level="$p->risk()" />
                        <div class="task-text">
                            <a href="{{ route('alerts.show', $p->alert->id) }}">{{ $p->title() }}@if ($count > 1) <span class="task-count">{{ $count }}×</span>@endif</a>
                            <small>{{ $p->host() }} · {{ $p->reason() }}</small>
                        </div>
                        @if ($gain > 0)
                            <span class="task-gain" title="Skor keamanan naik {{ $gain }} poin kalau ini dibereskan">+{{ $gain }} skor</span>
                        @endif
                        <a class="btn btn-primary btn-sm" href="{{ route('alerts.show', $p->alert->id) }}" aria-label="Tangani: {{ $p->title() }}">Tangani</a>
                    </li>
                @endforeach
            </ul>
            @if ($totals['open'] > $taskAlerts)
                <a class="link task-more" href="{{ $list(['status' => 'belum']) }}">Lihat semua {{ $totals['open'] }} yang belum ditangani ›</a>
            @endif
        @endif
    </x-ai-summary>

    <section class="panel" aria-labelledby="filtered-title">
        <div class="panel-head">
            <div>
                <h2 id="filtered-title">Baru disaring AI</h2>
                <p class="panel-sub">Kalau menurutmu ada yang salah, tandai sebagai ancaman.</p>
            </div>
            @if ($totals['all'] > 0)
                <a class="link" href="{{ $list() }}">Lihat semua {{ $totals['all'] }} alert ›</a>
            @endif
        </div>
        @if ($recentFiltered->isEmpty())
            <div class="empty">Belum ada alert yang disaring AI {{ $windowPhrase }}.</div>
        @else
            <div class="table-wrap">
                <table class="rows">
                    <thead>
                        <tr><th scope="col">Waktu</th><th scope="col">Kejadian</th><th scope="col">Server</th><th scope="col">Dari IP</th><th scope="col">Alasan AI</th><th scope="col">Aksi</th></tr>
                    </thead>
                    <tbody>
                        @foreach ($recentFiltered as $p)
                            <tr>
                                <td data-label="Waktu">{{ $p->timeLabel() }}</td>
                                <td class="event" data-label="Kejadian"><a href="{{ route('alerts.show', $p->alert->id) }}">{{ $p->title() }}</a></td>
                                <td data-label="Server">{{ $p->host() }}</td>
                                <td data-label="Dari IP" @class(['ip-none' => ! $p->hasSourceIp()])>{{ $p->sourceIp() }}</td>
                                <td class="reason-cell cell-stack" data-label="Alasan AI">{{ $p->reason() }}</td>
                                <td class="col-action">
                                    <form method="POST" action="{{ route('alerts.resolve', $p->alert->id) }}">
                                        @csrf
                                        <button class="btn btn-sm" name="resolution" value="{{ SecurityAlert::MARKED_THREAT }}" aria-label="Tandai ancaman: {{ $p->title() }}">Tandai ancaman</button>
                                    </form>
                                </td>
                            </tr>
                        @endforeach
                    </tbody>
                </table>
            </div>
        @endif
    </section>
</x-console-layout>
