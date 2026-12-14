{{-- An error message; the OWN-04 scan refusals are shown in Indonesian with a Verifikasi link
     (App\Support\ScanRefusal). Others go through lang/id.json, so a backend message that has an
     Indonesian line there is shown in Indonesian; the rest appear as they are. --}}
@props(['message', 'class' => 'step-error'])
@php($refusal = \App\Support\ScanRefusal::from($message))
<p {{ $attributes->class([$class, 'has-action' => $refusal]) }}>
    @if ($refusal)
        {{ $refusal['text'] }} <a class="link" href="{{ $refusal['url'] }}">{{ $refusal['action'] }} ›</a>
    @else
        {{ __($message) }}
    @endif
</p>
