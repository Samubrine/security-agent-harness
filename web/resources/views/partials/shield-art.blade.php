{{-- Decorative: a shield over a field of binary, swept by a scan line, with the kinds of things the
     agent works with (open ports, CVEs, the signed scope). Same digits on every load. --}}
@php
    mt_srand(1311);
    $rows = [];
    for ($r = 0; $r < 26; $r++) {
        $line = '';
        for ($c = 0; $c < 56; $c++) {
            $bit = mt_rand(0, 1);
            $line .= mt_rand(1, 100) <= 4 ? '<b>'.$bit.'</b>' : $bit;
            if ($c % 8 === 7) {
                $line .= ' ';
            }
        }
        $rows[] = $line;
    }
    mt_srand();
@endphp
<div class="shield-art" aria-hidden="true">
    <div class="bits">@foreach ($rows as $row)<span>{!! $row !!}</span>@endforeach</div>
    <div class="scan"></div>
    <div class="shield-core">
        <span class="art-ring"></span><span class="art-ring art-ring-2"></span>
        <svg viewBox="0 0 24 24"><path d="M12 2.5l8 3v6.2c0 4.4-3.1 8-8 9.8-4.9-1.8-8-5.4-8-9.8V5.5z"/><path d="M8.5 12l2.5 2.5 4.5-5"/></svg>
    </div>
    <span class="art-tag tag-1"><i></i>22/tcp ssh</span>
    <span class="art-tag tag-2"><i></i>CVE-2021-41773 · 7.5</span>
    <span class="art-tag tag-3"><i></i>scope signed ✓</span>
</div>
