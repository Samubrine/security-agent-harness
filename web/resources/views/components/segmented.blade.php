{{-- Segmented pills (design.md §4.11). Each option is a link, so filters work without JavaScript.
     options: [value => label]; counts: [value => n]; total: count shown on "Semua" (null hides it). --}}
@props(['name', 'label', 'options', 'current' => null, 'counts' => [], 'total' => null])
<div class="seg-group" role="group" aria-label="Filter {{ $label }}">
    <span class="seg-label" aria-hidden="true">{{ $label }}</span>
    <div class="seg">
        @php($query = request()->except(['page', $name]))
        <a href="{{ $query !== [] ? request()->url().'?'.http_build_query($query) : request()->url() }}" @class(['is-active' => $current === null]) @if ($current === null) aria-current="true" style="view-transition-name:seg-{{ $name }}" @endif>
            Semua @if ($total !== null)<span class="n">{{ $total }}</span>@endif
        </a>
        @foreach ($options as $value => $text)
            <a href="{{ request()->url().'?'.http_build_query($query + [$name => $value]) }}" @class(['is-active' => $current === $value]) @if ($current === $value) aria-current="true" style="view-transition-name:seg-{{ $name }}" @endif>
                {{ $text }} <span class="n">{{ $counts[$value] ?? 0 }}</span>
            </a>
        @endforeach
    </div>
</div>
