<section class="hub-code" aria-label="Code from the answers">
    <div class="hub-head">
        <h2>Code Visualizer</h2>
        <span class="badge">{{ $blocks->count() }} {{ \Illuminate\Support\Str::plural('block', $blocks->count()) }}</span>
    </div>
    <div class="hub-blocks">
        @forelse ($blocks as $block)
            <figure class="hub-block" wire:key="{{ $block['key'] }}">
                <figcaption><span>{{ $block['language'] }}</span><span>message #{{ $block['number'] }}</span></figcaption>
                {{-- wire:ignore keeps the highlighter's markup; a saved block never changes. --}}
                <pre wire:ignore><code class="language-{{ $block['language'] }}" x-data x-highlight>{{ $block['code'] }}</code></pre>
            </figure>
        @empty
            <p class="hub-none">Code from the answers appears here, with syntax highlighting.</p>
        @endforelse
    </div>
</section>
