{{-- KPI card (design.md §4.3). Tone follows what the number means: neutral | red | amber | teal. --}}
@props(['tone' => 'neutral', 'icon' => 'i-minus', 'label', 'value', 'chip' => null, 'href' => null, 'mono' => false])
<div {{ $attributes->class(['kpi', 'tone-'.$tone => $tone !== 'neutral']) }}>
    <div class="kpi-label"><span class="kpi-icon" aria-hidden="true"><svg class="ico"><use href="#{{ $icon }}"/></svg></span>{{ $label }}</div>
    <div class="kpi-row">
        <span class="kpi-value" @if (is_int($value) || ctype_digit((string) $value)) data-count="{{ $value }}" @endif>{{ $value }}</span>
        @if ($chip)
            @if ($href)
                <a class="kpi-chip" href="{{ $href }}">{{ $chip }}</a>
            @else
                <span @class(['kpi-chip', 'mono' => $mono])>{{ $chip }}</span>
            @endif
        @endif
    </div>
</div>
