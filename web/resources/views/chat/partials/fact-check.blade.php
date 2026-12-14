@if (is_array($check) && ($check['checked'] ?? 0) > 0)
    @php $issues = $check['issues'] ?? []; @endphp
    <div class="fact-check {{ $issues ? 'warn' : 'ok' }}">
        @if ($issues === [])
            <strong>✓ Cek fakta:</strong> semua {{ $check['checked'] }} fakta yang bisa dicek di jawaban ini (ID CVE, skor CVSS, ID run, klaim eksploitasi) cocok dengan bukti dari {{ $check['artifacts'] }} hasil alat.
        @else
            <strong>⚠ Cek fakta:</strong> {{ $check['supported'] }} dari {{ $check['checked'] }} fakta yang bisa dicek cocok dengan bukti. Yang tidak didukung bukti:
            <ul>
                @foreach ($issues as $issue)
                    <li><code>{{ $issue['claim'] }}</code>: {{ $issue['problem'] }}</li>
                @endforeach
            </ul>
        @endif
    </div>
@endif
