{{-- Timeline (design.md §4.9). steps: [{title, tag, time, text, state: done|now|todo}] --}}
@props(['steps' => []])
<ol {{ $attributes->class(['timeline']) }}>
    @foreach ($steps as $step)
        <li class="step is-{{ $step['state'] }}">
            <span class="mark" aria-hidden="true">@if ($step['state'] === 'done')<svg class="ico"><use href="#i-check"/></svg>@endif</span>
            <div>
                <div class="step-head">
                    <span class="step-title">{{ $step['title'] }}</span>
                    @if ($step['tag'])<span class="tag">{{ $step['tag'] }}</span>@endif
                    <span class="sr-only">({{ ['done' => 'selesai', 'now' => 'sekarang', 'todo' => 'belum'][$step['state']] }})</span>
                    @if ($step['time'])<span class="step-time">{{ $step['time'] }}</span>@endif
                </div>
                <p class="step-text">{{ $step['text'] }}</p>
            </div>
        </li>
    @endforeach
</ol>
