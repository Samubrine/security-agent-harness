{{-- Isometric illustration (design.md §4.12): servers feed logs into three stacked layers
     (SIEM, AI eskalasi, AI investigasi) under a shield. It shows how the product works. --}}
@php
    // Isometric slab: top rhombus centred on ($cx, $cy), half-width $w, thickness $t.
    $slab = function (float $cx, float $cy, float $w, float $t): array {
        $h = $w / 2;
        $pts = fn (array $p) => implode(' ', array_map(fn ($xy) => round($xy[0], 1).','.round($xy[1], 1), $p));

        return [
            'top' => $pts([[$cx, $cy - $h], [$cx + $w, $cy], [$cx, $cy + $h], [$cx - $w, $cy]]),
            'left' => $pts([[$cx - $w, $cy], [$cx, $cy + $h], [$cx, $cy + $h + $t], [$cx - $w, $cy + $t]]),
            'right' => $pts([[$cx + $w, $cy], [$cx, $cy + $h], [$cx, $cy + $h + $t], [$cx + $w, $cy + $t]]),
        ];
    };
    $cubes = [
        ['x' => 150, 'y' => 170, 'label' => 'server-lab'],
        ['x' => 490, 'y' => 180, 'label' => 'server-web'],
    ];
    $layers = [[340, 'SIEM'], [300, 'AI eskalasi'], [260, 'AI investigasi']]; // drawn bottom to top
@endphp
<svg class="iso" viewBox="0 0 660 600" role="img" aria-label="Server-lab, server-web dan vps mengirim log ke tiga lapis AEGIS: SIEM, AI eskalasi, dan AI investigasi, dengan perisai di atasnya.">
    <defs>
        <pattern id="iso-dots" width="5" height="5" patternUnits="userSpaceOnUse"><circle cx="1.5" cy="1.5" r=".9" fill="#2DD4BF" opacity=".85"/></pattern>
        <pattern id="iso-dots-dim" width="5" height="5" patternUnits="userSpaceOnUse"><circle cx="1.5" cy="1.5" r=".8" fill="#2DD4BF" opacity=".35"/></pattern>
        <pattern id="iso-grid" width="22" height="22" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="1" fill="#8E8A90" opacity=".25"/></pattern>
        <radialGradient id="iso-glow"><stop offset="0" stop-color="#2DD4BF" stop-opacity=".28"/><stop offset="1" stop-color="#2DD4BF" stop-opacity="0"/></radialGradient>
    </defs>
    <rect width="660" height="600" fill="url(#iso-grid)"/>
    <ellipse cx="320" cy="290" rx="250" ry="200" fill="url(#iso-glow)"/>

    @foreach ($cubes as $c)
        @php($s = $slab($c['x'], $c['y'], 56, 74))
        <g stroke="#2DD4BF" stroke-width="1.2" stroke-linejoin="round">
            <polygon points="{{ $s['left'] }}" fill="#0E0D0F"/><polygon points="{{ $s['left'] }}" fill="url(#iso-dots-dim)"/>
            <polygon points="{{ $s['right'] }}" fill="#0E0D0F"/><polygon points="{{ $s['right'] }}" fill="url(#iso-dots-dim)"/>
            <polygon points="{{ $s['top'] }}" fill="#0E0D0F"/><polygon points="{{ $s['top'] }}" fill="url(#iso-dots)"/>
        </g>
        <g stroke="#2DD4BF" stroke-width="1.6" stroke-linecap="round" opacity=".8">
            @foreach ([0, 16, 32] as $dy)<line x1="{{ $c['x'] - 46 }}" y1="{{ $c['y'] + 14 + $dy }}" x2="{{ $c['x'] - 30 }}" y2="{{ $c['y'] + 22 + $dy }}"/>@endforeach
        </g>
        <text x="{{ $c['x'] }}" y="{{ $c['y'] - 42 }}" text-anchor="middle" fill="#C9C5CB" font-family="JetBrains Mono, monospace" font-size="14">{{ $c['label'] }}</text>
    @endforeach

    {{-- vps below, sending logs up a dashed line --}}
    <line x1="320" y1="440" x2="320" y2="486" stroke="#2DD4BF" stroke-width="1.2" stroke-dasharray="3 5"/>
    @php($v = $slab(320, 516, 56, 52))
    <g stroke="#2DD4BF" stroke-width="1.2" stroke-linejoin="round">
        <polygon points="{{ $v['left'] }}" fill="#0E0D0F"/><polygon points="{{ $v['left'] }}" fill="url(#iso-dots-dim)"/>
        <polygon points="{{ $v['right'] }}" fill="#0E0D0F"/><polygon points="{{ $v['right'] }}" fill="url(#iso-dots-dim)"/>
        <polygon points="{{ $v['top'] }}" fill="#0E0D0F"/><polygon points="{{ $v['top'] }}" fill="url(#iso-dots)"/>
    </g>
    <text x="338" y="472" text-anchor="start" fill="#C9C5CB" font-family="JetBrains Mono, monospace" font-size="14">vps</text>

    @foreach ($layers as [$cy, $label])
        @php($s = $slab(320, $cy, 150, 22))
        <g stroke="#2DD4BF" stroke-width="1.2" stroke-linejoin="round">
            <polygon points="{{ $s['left'] }}" fill="#0E0D0F"/><polygon points="{{ $s['left'] }}" fill="url(#iso-dots-dim)"/>
            <polygon points="{{ $s['right'] }}" fill="#0E0D0F"/><polygon points="{{ $s['right'] }}" fill="url(#iso-dots-dim)"/>
            <polygon points="{{ $s['top'] }}" fill="#0E0D0F"/><polygon points="{{ $s['top'] }}" fill="url(#iso-dots)"/>
        </g>
        <circle cx="474" cy="{{ $cy + 11 }}" r="3" fill="#2DD4BF"/>
        <line x1="478" y1="{{ $cy + 11 }}" x2="530" y2="{{ $cy + 11 }}" stroke="#8E8A90" stroke-width="1"/>
        <text x="540" y="{{ $cy + 16 }}" fill="#F4F3F2" font-family="Inter Variable, Inter, sans-serif" font-size="16">{{ $label }}</text>
    @endforeach

    {{-- shield on top --}}
    <g transform="translate(320 168)">
        <path d="M0 -58 L44 -42 V-6 C44 26 24 46 0 58 C-24 46 -44 26 -44 -6 V-42 Z" fill="#0E0D0F" stroke="#5EEAD4" stroke-width="2" stroke-linejoin="round"/>
        <path d="M0 -58 L44 -42 V-6 C44 26 24 46 0 58 C-24 46 -44 26 -44 -6 V-42 Z" fill="url(#iso-dots-dim)"/>
        <path d="M-17 -2 L-4 11 L19 -14" fill="none" stroke="#F4F3F2" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>
    </g>
</svg>
