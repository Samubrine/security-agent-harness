{{-- Ringkasan AI (design.md §4.7): what happened and what to do, then whatever the page adds below. --}}
@props(['text' => null, 'meta' => null])
<section {{ $attributes->class(['aicard']) }} aria-labelledby="ai-summary-label">
    <span class="ai-label" id="ai-summary-label">Ringkasan AI</span>
    <p class="ai-text">{{ $text ?: 'AI belum selesai memeriksa alert ini. Ringkasannya muncul di sini setelah pemeriksaan selesai.' }}</p>
    @if ($meta)<p class="ai-meta">{{ $meta }}</p>@endif
    {{ $slot }}
</section>
