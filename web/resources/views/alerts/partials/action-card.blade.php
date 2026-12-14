{{-- One step in Langkah perbaikan (#46). $a: the proposed action, $p: the AlertPresenter,
     $stateText / $stateAction: its status line.
     - Tier 1/2 waiting for the owner: exact parameters, rollback time, the SHA-256 the approval is
       bound to, and Izinkan / Tolak, which open the password dialog (UI-01, APR-01/02).
     - Tier 3 advisory: steps the owner runs themselves, never an execute button, with the
       lockout warning and prerequisite when there is one (UI-01, UI-02, GOV-06).
     - Decided and run (or refused, failed, reaped): its outcome from the latest receipt.
     - Anything else: the one-line row it always was.
     Parameters and the rationale come from the AI and the logs it read (T3), so they are shown as
     quoted data, never as instructions (M-02). --}}
@php
    $params = is_array($a['parameters'] ?? null) ? $a['parameters'] : [];
    $prerequisite = is_string($params['prerequisite'] ?? null) ? $params['prerequisite'] : null;
    $shown = array_diff_key($params, array_flip(\App\Models\ActionApproval::ENVELOPE_METADATA_KEYS), ['prerequisite' => true]);
    $value = fn ($v) => is_scalar($v) ? (is_bool($v) ? ($v ? 'true' : 'false') : (string) $v) : json_encode($v, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    $awaits = \App\Support\AlertPresenter::awaitsApproval($a);
    $advisory = \App\Support\AlertPresenter::isAdvisory($a);
@endphp

@if ($awaits)
    @php($hash = $p->argsHash($a))
    @php($rollback = \App\Support\AlertPresenter::rollbackMinutes($a))
    <li class="action-card is-approval">
        <div class="action-card-head">
            <span class="item-title">{{ $a['title'] }}</span>
            <span class="item-state is-action">{{ $stateText }}</span>
        </div>
        <p class="item-text">Alasan AI: <q class="quoted">{{ $a['rationale'] ?? 'tidak disertakan' }}</q></p>
        <dl class="facts action-facts">
            <dt>Target</dt><dd class="mono">{{ $a['target_alias'] ?? $p->host() }}</dd>
            @foreach ($shown as $key => $v)
                <dt class="mono">{{ $key }}</dt><dd><code class="quoted-data">{{ $value($v) }}</code></dd>
            @endforeach
            <dt>Dibatalkan otomatis</dt><dd>{{ $rollback !== null ? 'setelah '.$rollback.' menit' : 'tidak, tindakan ini tetap sampai dibatalkan' }}</dd>
            <dt>Sidik SHA-256</dt><dd class="digest" title="{{ $hash }}">{{ $hash }}</dd>
        </dl>
        <p class="faint action-note">Nilai di atas dikutip apa adanya dari hasil AI dan log, bukan perintah untukmu. Izinmu terikat ke sidik SHA-256 ini: kalau isinya berubah, izin ditolak.</p>
        <div class="decision">
            <button type="button" class="btn" @click="open(@js(['actionId' => $a['action_id'], 'title' => $a['title'], 'hash' => $hash, 'decision' => 'decline']))">Tolak</button>
            <button type="button" class="btn btn-primary" @click="open(@js(['actionId' => $a['action_id'], 'title' => $a['title'], 'hash' => $hash, 'decision' => 'approve']))">Izinkan</button>
        </div>
    </li>
@elseif ($advisory)
    @php($steps = collect($shown)->map(fn ($v, $k) => $k.': '.$value($v))->implode("\n"))
    <li class="action-card is-advisory" x-data="{ copied: false }">
        <div class="action-card-head">
            <span class="item-title">{{ $a['title'] }}</span>
            <span class="item-state">Saran, kerjakan sendiri</span>
        </div>
        <p class="item-text">AEGIS tidak menjalankan langkah ini. Kerjakan sendiri di server kalau kamu setuju. Alasan AI: <q class="quoted">{{ $a['rationale'] ?? 'tidak disertakan' }}</q></p>
        @if ($prerequisite !== null)
            <div class="action-warn" role="note">
                <svg class="ico" aria-hidden="true"><use href="#i-warn"/></svg>
                <div><strong>Bisa memutus aksesmu ke server.</strong> Sebelum mulai: <q class="quoted">{{ $prerequisite }}</q></div>
            </div>
        @endif
        @if ($steps !== '')
            <div class="cmd cmd-block">
                <pre class="quoted-data">{{ $steps }}</pre>
                <button type="button" class="btn btn-sm" @click="navigator.clipboard?.writeText(@js($steps)); copied = true; setTimeout(() => copied = false, 1600)"
                        x-text="copied ? 'Tersalin' : 'Salin'">Salin</button>
            </div>
        @endif
    </li>
@elseif ($outcome = $p->outcome($a))
    {{-- Decided and handed to AEGIS: the receipt, not the approval, says what happened. --}}
    <li class="item">
        <div>
            <span class="item-title">{{ $a['title'] }}</span>
            <span class="item-text">{{ $outcome['text'] }}
                @if ($outcome['verify'] && Route::has('servers.index'))<a class="link" href="{{ route('servers.index') }}">Buka Server dan log ›</a>@endif
            </span>
            @if ($outcome['detail'] !== null)
                <details class="llm-error-detail">
                    <summary>Detail teknis</summary>
                    <code>{{ $outcome['detail'] }}</code>
                </details>
            @endif
        </div>
        <span @class(['item-state', 'is-warn' => ! $outcome['ok']])>{{ $outcome['state'] }}</span>
    </li>
@else
    <li class="item">
        <div>
            <span class="item-title">{{ $a['title'] }}</span>
            <span class="item-text">{{ $a['execution_result']['output_summary'] ?? $a['rationale'] }}</span>
        </div>
        <span @class(['item-state', 'is-action' => $stateAction])>{{ $stateText }}</span>
    </li>
@endif
