{{-- An answer the agent could not give because the AI server failed. The backend stores the raw
     error; here it becomes a plain explanation, a one-click retry and the details folded away.
     $content: the stored message. $question: the owner's question before it. $isLatest. --}}
@php
    $detail = trim(\Illuminate\Support\Str::after($content, '**The language model could not be reached.**'));
    $code = preg_match('/HTTP (\d{3})/', $detail, $m) ? (int) $m[1] : null;
    $explain = match (true) {
        in_array($code, [502, 503, 504], true) => 'Server AI tidak menjawab tepat waktu. Kemungkinan sedang sibuk atau down sebentar. Ini bukan masalah di pertanyaanmu.',
        in_array($code, [401, 403], true) => 'Server AI menolak API key. Minta pengelola server mengecek LLM_API_KEY di .env.',
        $code === 429 => 'Server AI sedang menerima terlalu banyak permintaan. Tunggu sebentar, lalu coba lagi.',
        default => 'Server AI tidak bisa dihubungi. Cek koneksinya, lalu coba lagi.',
    };
    // Gateway pages arrive as HTML; show their text, not their tags.
    $plain = trim(preg_replace('/\s+/', ' ', strip_tags(html_entity_decode($detail))));
@endphp
<div class="llm-error" role="alert">
    <div class="llm-error-head">
        <svg class="ico" aria-hidden="true"><use href="#i-warn"/></svg>
        <strong>Server AI tidak bisa dihubungi{{ $code ? ' (HTTP '.$code.')' : '' }}</strong>
    </div>
    <p>{{ $explain }}</p>
    @if ($isLatest && $question !== null)
        <button type="button" class="btn btn-sm" @click="resend(@js($question))" :disabled="busy">Kirim ulang</button>
    @endif
    @if ($plain !== '')
        <details class="llm-error-detail">
            <summary>Detail teknis</summary>
            <code>{{ $plain }}</code>
        </details>
    @endif
</div>
