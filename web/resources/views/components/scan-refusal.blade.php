{{-- An error message; the OWN-04 scan refusals are shown in Indonesian with a Verifikasi link
     (App\Support\ScanRefusal). Others appear as they are. --}}
@props(['message', 'class' => 'step-error'])
@php($refusal = \App\Support\ScanRefusal::from($message))
<p {{ $attributes->class([$class, 'has-action' => $refusal]) }}>
    @if ($refusal)
        {{ $refusal['text'] }} <a class="link" href="{{ $refusal['url'] }}">{{ $refusal['action'] }} ›</a>
    @else
        {{ $message }}
    @endif
</p>
