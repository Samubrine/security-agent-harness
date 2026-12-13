@php
    $resolved = $action['resolved'] ?? null;
    $skill = str_replace('_', ' ', (string) ($action['skill'] ?? 'investigation'));
@endphp
@if ($resolved !== null)
    <p class="action-resolved">
        @if (($action['type'] ?? '') === 'approval')
            {{ $resolved === 'approve' ? '✓ Kamu mengizinkan langkah ini.' : '✗ Kamu menolak langkah ini.' }}
        @else
            ✓ Kamu memilih <code>{{ $resolved }}</code>.
        @endif
    </p>
@elseif (! $isLatest)
    <p class="action-resolved">Pertanyaan ini tidak dijawab.</p>
@elseif (($action['type'] ?? '') === 'approval')
    <div class="action-card">
        <div class="tool-steps-title"><span><svg class="ico" aria-hidden="true" style="width:14px;height:14px;vertical-align:-2px"><use href="#i-warn"/></svg> Perlu izinmu</span><span>policy verdict: ask</span></div>
        <div class="action-body">
            <p>Harness melewati {{ count($action['requests'] ?? []) === 1 ? 'satu langkah' : count($action['requests']).' langkah' }} dari {{ $skill }}{{ ! empty($action['target']) ? ' di '.$action['target'] : '' }} karena perlu izin manusia dulu:</p>
            <ul>
                @foreach ($action['requests'] ?? [] as $request)
                    <li><strong>{{ $request['provider'] }}</strong> untuk <code>{{ $request['capability'] }}</code>: {{ $request['reason'] }}.</li>
                @endforeach
            </ul>
            <div class="action-buttons">
                <form method="POST" action="{{ route('chat.resolve', [$message->chat_session_id, $message->id]) }}" @submit.prevent="run($el)">
                    @csrf
                    <input type="hidden" name="decision" value="approve">
                    <button class="btn btn-primary" type="submit" :disabled="busy" :class="{ 'is-loading': busy }"><span>Izinkan dan jalankan lagi</span></button>
                </form>
                <form method="POST" action="{{ route('chat.resolve', [$message->chat_session_id, $message->id]) }}" @submit.prevent="run($el)">
                    @csrf
                    <input type="hidden" name="decision" value="decline">
                    <button class="btn" type="submit" :disabled="busy" :class="{ 'is-loading': busy }"><span>Tolak</span></button>
                </form>
            </div>
            <p class="hint">Izinmu hanya berlaku untuk permintaan di atas, untuk satu kali jalan ulang. Permintaan baru tetap ditolak.</p>
        </div>
    </div>
@elseif (($action['type'] ?? '') === 'context')
    @php $field = $action['fields'][0] ?? ['name' => 'target', 'label' => 'Target yang mana?', 'options' => []]; @endphp
    <div class="action-card is-context">
        <div class="tool-steps-title"><span>Perlu satu info lagi</span><span>{{ $skill }}</span></div>
        <form class="action-body" method="POST" action="{{ route('chat.resolve', [$message->chat_session_id, $message->id]) }}" @submit.prevent="run($el)">
            @csrf
            <label class="label" for="ctx-{{ $message->id }}">{{ $field['label'] }}</label>
            <div class="action-buttons">
                <select class="input" id="ctx-{{ $message->id }}" name="{{ $field['name'] }}" style="max-width:260px">
                    @foreach ($field['options'] as $option)
                        <option value="{{ $option }}">{{ $option }}</option>
                    @endforeach
                </select>
                <button class="btn btn-primary" type="submit" :disabled="busy" :class="{ 'is-loading': busy }"><span>Lanjutkan</span></button>
            </div>
            <p class="hint">Pilihannya diambil dari scope yang ditandatangani, jadi hanya target yang diizinkan yang bisa dipilih.</p>
        </form>
    </div>
@endif
