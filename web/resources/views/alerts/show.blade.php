@php
    /** @var \App\Support\AlertPresenter $p */
    $alert = $p->alert;
    $inv = $p->investigation();
    $esc = $p->escalation();
    $findings = $p->findings();
    $evidence = $p->evidence();
    $actions = $p->actions();
    $pending = count($p->pendingActions());
    $confirmed = count(array_filter($findings, fn ($f) => ($f['status'] ?? '') === 'confirmed'));
    $possible = count($findings) - $confirmed;
    $integrity = $p->integrity();
    $checks = $p->crossChecks();
    $gaps = $p->evidenceGaps();
    $rawExcerpt = $alert->inbound_payload['evidence_context']['raw_excerpt'] ?? [];

    $severityLevel = fn (?string $s) => match ($s) { 'critical', 'high' => 'tinggi', 'medium' => 'sedang', default => 'rendah' };
    $provider = fn (string $prov) => match (true) {
        $prov === '' => 'Sumber tidak tercatat',
        str_ends_with($prov, ':logfile') => 'Log',
        str_ends_with($prov, ':nmap') => 'Scan port',
        str_contains($prov, 'nvd') || str_contains($prov, 'cve') => 'Data CVE',
        default => $prov,
    };
    $actionState = fn (array $a) => match ($a['approval_status'] ?? '') {
        'pending' => ['Menunggu izinmu', true],
        'auto_approved' => [($a['execution_result']['status'] ?? '') === 'executed' ? 'Sudah dijalankan AI' : 'Disetujui otomatis', false],
        'approved' => ['Kamu izinkan', false],
        'declined' => ['Kamu tolak', false],
        'advisory' => ['Saran, kerjakan sendiri', false],
        'denied_by_policy' => ['Ditolak aturan AI', false],
        default => [$a['approval_status'] ?? 'tidak diketahui', false],
    };
    $relation = ['agreement' => 'Sumber sepakat', 'conflict' => 'Sumber bertentangan', 'corroboration' => 'Saling menguatkan'];

    // Back to the list the owner came from, filters and page included; otherwise the plain list.
    // Same scheme, host and port as this app, compared part by part (a string prefix would let
    // http://<host>.evil.test through).
    $previous = url()->previous();
    $prev = parse_url($previous) ?: [];
    $list = parse_url(route('alerts.index')) ?: [];
    $sameOrigin = collect(['scheme', 'host', 'port'])->every(fn ($k) => ($prev[$k] ?? null) === ($list[$k] ?? null));
    $backUrl = $sameOrigin && ($prev['path'] ?? null) === ($list['path'] ?? null) ? $previous : route('alerts.index');
    $when = \Illuminate\Support\Str::lcfirst($p->timeLabel());
    $meta = collect([
        $p->dispositionLabel() ? 'Kesimpulan AI: '.$p->dispositionLabel() : null,
        isset($esc['model_id']) ? 'model '.$esc['model_id'] : null,
        isset($inv['stats']['duration_ms']) ? 'diperiksa dalam '.max(1, (int) round($inv['stats']['duration_ms'] / 1000)).' detik' : null,
    ])->filter()->implode(' · ');
@endphp
<x-console-layout :title="$p->title()">
    <div class="page-head">
        <div>
            <a class="back" href="{{ $backUrl }}"><svg class="ico" aria-hidden="true"><use href="#i-back"/></svg>Daftar alert</a>
            <h1>{{ $p->title() }} <x-badge :level="$p->risk()" :label="'Risiko '.mb_strtolower($p->riskLabel())" /></h1>
            <p class="sub">{{ $p->host() }}, {{ $when }} · {{ $p->statusLabel() }}</p>
        </div>
        <div class="head-actions">
            @if ($alert->owner_resolution === null || $alert->owner_resolution === \App\Models\SecurityAlert::MARKED_THREAT)
                <form method="POST" action="{{ route('alerts.resolve', $alert->id) }}" class="decision">
                    @csrf
                    <button class="btn" name="resolution" value="not_a_threat">Bukan ancaman</button>
                    <button class="btn btn-primary" name="resolution" value="resolved">Tandai selesai</button>
                </form>
            @else
                <form method="POST" action="{{ route('alerts.resolve', $alert->id) }}" class="decision">
                    @csrf
                    <button class="btn" name="resolution" value="reopen">Buka lagi</button>
                </form>
            @endif
        </div>
    </div>

    <div class="kpis">
        @if ($inv === null)
            <x-kpi-card icon="i-minus" label="Pemeriksaan AI" :value="$p->statusLabel()" :chip="$p->reason()" />
        @elseif ($confirmed > 0)
            <x-kpi-card :tone="$p->risk() === 'tinggi' ? 'red' : 'amber'" icon="i-alert" label="Temuan terbukti" :value="$confirmed"
                        :chip="$possible > 0 ? $possible.' lagi masih dugaan' : 'didukung bukti'" />
        @else
            <x-kpi-card :tone="$possible === 0 ? 'teal' : 'neutral'" :icon="$possible === 0 ? 'i-check' : 'i-minus'" label="Temuan terbukti" value="0"
                        :chip="$possible > 0 ? $possible.' masih dugaan' : 'tidak ada ancaman'" />
        @endif

        <x-kpi-card :tone="$pending > 0 ? 'amber' : 'neutral'" :icon="$pending > 0 ? 'i-alert' : 'i-check'" label="Butuh izinmu" :value="$pending"
                    :chip="$pending > 0 ? 'lihat langkah perbaikan' : 'tidak ada'" :href="$pending > 0 ? '#langkah' : null" />

        <x-kpi-card icon="i-minus" label="IP sumber" :value="$p->hasSourceIp() ? '1' : '0'"
                    :chip="$p->hasSourceIp() ? $p->sourceIp() : 'tidak tercatat'" :mono="$p->hasSourceIp()" />
    </div>

    <x-ai-summary :text="$p->summary()" :meta="$meta ?: null">
        <x-ai-composer
            :context="'Tentang alert “'.$p->title().'” di '.$p->host().' ('.$p->timeLabel().', ID '.$p->alert->alert_id.').'"
            :placeholder="'Tanya AI soal kejadian ini, misalnya: apa yang harus aku lakukan dulu?'"
            :chips="['Kenapa ini berbahaya?', 'Apa yang harus aku lakukan dulu?', 'Buatkan laporan singkat']" />
    </x-ai-summary>

    <div class="grid-2">
        <section class="panel" aria-labelledby="temuan">
            <div class="panel-head"><h2 id="temuan">Temuan</h2><span class="panel-note">{{ count($findings) }} temuan</span></div>
            @forelse ($findings as $f)
                <article class="finding">
                    <div class="finding-head">
                        <h3 class="finding-title">{{ $f['title'] }}</h3>
                        <x-badge :level="$severityLevel($f['severity'] ?? null)" />
                    </div>
                    @if (! empty($f['narrative']))<p>{{ $f['narrative'] }}</p>@endif
                    <div class="finding-meta">
                        <span class="tag">{{ ($f['status'] ?? '') === 'confirmed' ? 'Terbukti' : 'Dugaan' }}</span>
                        @foreach ($f['cves'] ?? [] as $cve)<span class="tag mono">{{ $cve }}</span>@endforeach
                        <span class="tag">{{ count($f['evidence_refs'] ?? []) }} bukti</span>
                    </div>
                </article>
            @empty
                <p class="muted">
                    @if ($inv === null) Temuan muncul setelah AI selesai memeriksa.
                    @else AI tidak menemukan ancaman. Alasannya ada di Ringkasan AI di atas. @endif
                </p>
            @endforelse
        </section>

        <section class="panel" aria-labelledby="perjalanan">
            <h2 id="perjalanan">Perjalanan kejadian</h2>
            <x-timeline :steps="$p->timeline()" />
        </section>
    </div>

    <div class="grid-2">
        <section class="panel" aria-labelledby="bukti">
            <div class="panel-head"><h2 id="bukti">Bukti</h2>
                @if ($inv !== null)<span class="panel-note">Setiap bukti punya sidik SHA-256</span>@endif
            </div>

            @if ($evidence !== [])
                <div class="table-wrap">
                    <table class="rows rows-fixed">
                        <thead><tr><th scope="col" class="col-source">Sumber</th><th scope="col">Isi</th><th scope="col" class="col-act">Aksi</th></tr></thead>
                        <tbody>
                            @foreach ($evidence as $i => $ev)
                                <tr>
                                    <td data-label="Sumber">{{ $provider($ev['provider']) }}</td>
                                    <td class="cell-stack" data-label="Isi"><span class="excerpt" title="{{ $ev['excerpt'] ?? '' }}">{{ $ev['excerpt'] ?? 'Isi tidak disertakan, lihat sidik SHA-256' }}</span></td>
                                    <td class="col-action">
                                        <button type="button" class="btn btn-ghost btn-sm" data-dialog-open="ev-{{ $i }}"
                                                aria-haspopup="dialog" aria-controls="ev-{{ $i }}">Lihat bukti</button>
                                    </td>
                                </tr>
                            @endforeach
                        </tbody>
                    </table>
                </div>
            @elseif ($rawExcerpt !== [])
                <p class="muted" style="margin-top:0">Baris log yang dikirim SIEM. AI belum menautkannya ke temuan.</p>
                <pre class="codeblock">{{ implode("\n", $rawExcerpt) }}</pre>
            @else
                <p class="muted">Belum ada bukti yang tercatat.</p>
            @endif

            @if ($integrity)
                <div class="integrity" aria-label="Pemeriksaan keaslian bukti">
                    <x-badge :level="$integrity['chain_verified'] ? 'aman' : 'sedang'" :label="$integrity['chain_verified'] ? 'Rantai bukti utuh' : 'Rantai bukti belum terverifikasi'" />
                    <x-badge :level="$integrity['all_findings_evidenced'] ? 'aman' : 'sedang'" :label="$integrity['all_findings_evidenced'] ? 'Semua temuan punya bukti' : 'Ada temuan tanpa bukti'" />
                    @if (($integrity['rejected_findings_count'] ?? 0) > 0)
                        <x-badge level="rendah" :label="$integrity['rejected_findings_count'].' klaim AI ditolak karena tanpa bukti'" />
                    @endif
                </div>
            @endif

            @if ($inv !== null)
                <h3 class="item-title" style="display:block;margin:22px 0 10px">Pemeriksaan silang dan celah bukti</h3>
                @if ($checks === [] && $gaps === [])
                    <p class="muted" style="margin:0;font-size:14px">Tidak ada sumber yang bertentangan dan tidak ada celah bukti.</p>
                @else
                    <ul class="items">
                        @foreach ($checks as $c)
                            <li class="item">
                                <div><span class="item-title">{{ $c['subject'] }}</span>
                                    <span class="item-text">{{ collect($c['sources'])->map(fn ($s) => $s['provider'].(! empty($s['version']) ? ' '.$s['version'] : ''))->implode(', ') }}</span></div>
                                <span @class(['item-state', 'is-action' => $c['relation'] === 'conflict'])>{{ $relation[$c['relation']] ?? $c['relation'] }}</span>
                            </li>
                        @endforeach
                        @foreach ($gaps as $g)
                            <li class="item">
                                <div><span class="item-title">Celah bukti: {{ $g['impact'] }}</span>
                                    <span class="item-text">{{ $g['kind'] }}@if (! empty($g['capability'])) · butuh {{ $g['capability'] }}@endif</span></div>
                                <span class="item-state">belum bisa dicek</span>
                            </li>
                        @endforeach
                    </ul>
                @endif
            @endif
        </section>

        <section class="panel" aria-labelledby="langkah-title" id="langkah">
            <div class="panel-head"><h2 id="langkah-title">Langkah perbaikan</h2>
                @if ($actions !== [])<span class="panel-note">{{ $pending }} menunggu izinmu</span>@endif
            </div>
            @if ($actions === [])
                <p class="muted">
                    @if ($inv === null) Langkah perbaikan muncul setelah AI selesai memeriksa.
                    @else Tidak ada yang perlu diperbaiki untuk kejadian ini. @endif
                </p>
            @else
                <div @if ($pending > 0) x-data="approveAction" data-resolve-url="{{ str_replace(['ALERT-PLACEHOLDER', 'ACTION-PLACEHOLDER'], ['__ALERT__', '__ACTION__'], route('api.v1.alerts.actions.resolve', ['alert_id' => 'ALERT-PLACEHOLDER', 'action_id' => 'ACTION-PLACEHOLDER'])) }}"
                     data-alert-id="{{ $alert->alert_id }}" data-server-id="{{ $alert->server_id }}" @endif>
                    <ul class="items">
                        @foreach ($actions as $a)
                            @php([$stateText, $stateAction] = $actionState($a))
                            @include('alerts.partials.action-card')
                        @endforeach
                    </ul>
                    @if ($pending > 0)
                        @include('alerts.partials.approve-dialog')
                    @endif
                </div>
            @endif
        </section>
    </div>

    {{-- SHA-256 evidence drawers: one native dialog per evidence row (Esc and the backdrop close it). --}}
    @foreach ($evidence as $i => $ev)
        <dialog class="drawer" id="ev-{{ $i }}" aria-labelledby="ev-{{ $i }}-title" data-backdrop-close>
            <div class="drawer-inner" x-data="{ copied: false }">
                <div class="drawer-head">
                    <h2 id="ev-{{ $i }}-title">Bukti dari {{ mb_strtolower($provider($ev['provider'])) }}</h2>
                    <form method="dialog"><button class="round-btn" aria-label="Tutup" style="border:0"><svg class="ico" aria-hidden="true"><use href="#i-close"/></svg></button></form>
                </div>
                <dl class="facts">
                    <dt>Sidik SHA-256</dt><dd class="digest">{{ $ev['artifact_sha256'] }}</dd>
                    <dt>Sumber</dt><dd class="mono">{{ $ev['provider'] !== '' ? $ev['provider'] : 'Tidak tercatat' }}</dd>
                    @if (! empty($ev['media_type']))<dt>Jenis isi</dt><dd class="mono">{{ $ev['media_type'] }}</dd>@endif
                    @if (is_numeric($ev['byte_start']) && is_numeric($ev['byte_end']))
                        <dt>Rentang byte</dt><dd>{{ number_format((int) $ev['byte_start'], 0, ',', '.') }} sampai {{ number_format((int) $ev['byte_end'], 0, ',', '.') }}</dd>
                    @endif
                    <dt>Mendukung</dt><dd>{{ implode(', ', $ev['findings']) }}</dd>
                </dl>
                <pre class="codeblock">{{ $ev['excerpt'] ?? 'Isi tidak disertakan di hasil pemeriksaan.' }}</pre>
                <div class="copy-row">
                    <button type="button" class="btn btn-sm" @click="navigator.clipboard.writeText(@js($ev['artifact_sha256'])).then(() => { copied = true; setTimeout(() => copied = false, 2000) })">
                        <span x-text="copied ? 'Tersalin' : 'Salin sidik SHA-256'">Salin sidik SHA-256</span>
                    </button>
                    <span class="faint" style="font-size:13px">Cocokkan dengan sidik di arsip pemeriksaan untuk memastikan bukti tidak berubah.</span>
                </div>
            </div>
        </dialog>
    @endforeach
</x-console-layout>
