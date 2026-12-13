{{-- Risk badge (design.md §4.4): level is tinggi | sedang | rendah | aman. Always carries text. --}}
@props(['level' => 'rendah', 'label' => null])
@php
    $class = ['tinggi' => 'b-high', 'sedang' => 'b-med', 'rendah' => 'b-low', 'aman' => 'b-ok'][$level] ?? 'b-low';
    $text = $label ?? (['tinggi' => 'Tinggi', 'sedang' => 'Sedang', 'rendah' => 'Rendah', 'aman' => 'Aman'][$level] ?? ucfirst($level));
@endphp
<span {{ $attributes->class(['badge', $class]) }}>{{ $text }}</span>
