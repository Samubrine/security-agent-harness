<?php

namespace App\Support;

use App\Models\ActionApproval;
use App\Models\SecurityAlert;
use Carbon\CarbonInterface;
use Illuminate\Support\Carbon;
use Illuminate\Support\Str;

/**
 * Turns a stored alert (investigation_result_v1 payload) into what the alert pages show:
 * plain-language title, risk level, status group with a short reason, and time label.
 *
 * Vocabulary follows design.md §6: Belum ditangani / Disaring AI / Selesai, risk Tinggi / Sedang / Rendah.
 */
class AlertPresenter
{
    public const GROUP_OPEN = 'belum';

    public const GROUP_FILTERED = 'disaring';

    public const GROUP_WORKING = 'diperiksa';

    public const GROUP_DONE = 'selesai';

    public const GROUP_LABELS = [
        self::GROUP_OPEN => 'Belum ditangani',
        self::GROUP_WORKING => 'Diperiksa AI',
        self::GROUP_FILTERED => 'Disaring AI',
        self::GROUP_DONE => 'Selesai',
    ];

    public const RISK_LABELS = ['tinggi' => 'Tinggi', 'sedang' => 'Sedang', 'rendah' => 'Rendah'];

    private const DAYS = ['Min', 'Sen', 'Sel', 'Rab', 'Kam', 'Jum', 'Sab'];

    private const DISPOSITIONS = [
        'confirmed_threat' => 'Ancaman terbukti',
        'suspected_threat' => 'Dugaan ancaman',
        'false_positive' => 'Bukan ancaman',
        'inconclusive' => 'Belum bisa disimpulkan',
    ];

    /** @var array<string, mixed> */
    public readonly array $contract;

    public function __construct(public readonly SecurityAlert $alert)
    {
        $this->contract = $alert->toContractArray();
    }

    public static function for(SecurityAlert $alert): self
    {
        return new self($alert);
    }

    /** @return array<string, mixed>|null */
    public function investigation(): ?array
    {
        return is_array($this->contract['investigation'] ?? null) ? $this->contract['investigation'] : null;
    }

    /** @return array<string, mixed>|null */
    public function escalation(): ?array
    {
        return is_array($this->contract['escalation'] ?? null) ? $this->contract['escalation'] : null;
    }

    public function pipelineStatus(): string
    {
        return (string) ($this->contract['pipeline_status'] ?? $this->alert->pipeline_status ?? 'queued');
    }

    /** The SIEM's own severity: the floor the AI is not allowed to hide (UI-04). */
    public function siemSeverity(): string
    {
        return (string) ($this->contract['alert_summary']['siem_severity'] ?? $this->alert->siem_severity ?? 'info');
    }

    public function isSevere(): bool
    {
        return in_array($this->siemSeverity(), ['high', 'critical'], true);
    }

    /** tinggi | sedang | rendah: the AI's overall severity when it has one, else the SIEM's. */
    public function risk(): string
    {
        $severity = $this->investigation()['overall_severity'] ?? null;
        if ($severity === null || ($severity === 'none' && $this->isSevere())) {
            $severity = $this->siemSeverity();
        }

        return match ($severity) {
            'critical', 'high' => 'tinggi',
            'medium' => 'sedang',
            default => 'rendah',
        };
    }

    public function riskLabel(): string
    {
        return self::RISK_LABELS[$this->risk()];
    }

    public function group(): string
    {
        if ($this->alert->owner_resolution === SecurityAlert::MARKED_THREAT) {
            return self::GROUP_OPEN;
        }
        if ($this->alert->owner_resolution !== null) {
            return self::GROUP_DONE;
        }

        return match ($this->pipelineStatus()) {
            'queued', 'investigating' => self::GROUP_WORKING,
            // A High/Critical SIEM alert is never tucked away as noise: it stays open for the owner.
            'filtered_noise', 'out_of_scope' => $this->isSevere() ? self::GROUP_OPEN : self::GROUP_FILTERED,
            default => self::GROUP_OPEN, // awaiting_review, awaiting_approval, handled, failed
        };
    }

    public function statusLabel(): string
    {
        return self::GROUP_LABELS[$this->group()];
    }

    /** True when the status text should be bright: the owner has something to do. */
    public function needsAction(): bool
    {
        return $this->group() === self::GROUP_OPEN;
    }

    /** One short line under the status that says why it is in that group. */
    public function reason(): string
    {
        if ($this->alert->owner_resolution === SecurityAlert::MARKED_THREAT) {
            return 'Kamu tandai ancaman, AI menilainya aman';
        }
        if ($this->alert->owner_resolution === 'not_a_threat') {
            return 'Kamu tandai bukan ancaman';
        }
        if ($this->alert->owner_resolution !== null) {
            return 'Kamu tandai selesai';
        }

        $status = $this->pipelineStatus();

        return match ($status) {
            'queued' => 'Menunggu giliran diperiksa',
            'investigating' => 'AI sedang memeriksa bukti',
            'awaiting_approval' => $this->pendingCountReason(),
            'awaiting_review' => 'AI butuh pendapatmu',
            'handled' => ($this->escalation()['governance_mode'] ?? null) === 'advisory'
                ? 'AI memberi saran, kerjakan sendiri'
                : 'AI sudah bertindak, cek hasilnya',
            'failed' => 'Pemeriksaan AI gagal, cek manual',
            'out_of_scope' => $this->isSevere()
                ? 'Risiko tinggi, server belum terverifikasi'
                : 'Server belum terverifikasi',
            'filtered_noise' => $this->isSevere()
                ? 'AI menilai aman, tapi risiko tinggi tetap kamu cek'
                : $this->filterReason(),
            default => Str::headline($status),
        };
    }

    /** Attack type for the Jenis serangan donut: ssh | port | web | lainnya. */
    public function attackType(): string
    {
        return match ($this->alert->rule_category ?? ($this->alert->inbound_payload['rule']['category'] ?? null)) {
            'authentication' => 'ssh',
            'port_scan' => 'port',
            'web_attack' => 'web',
            default => 'lainnya',
        };
    }

    /** Plain-language title: what happened plus a number (design.md §6). */
    public function title(): string
    {
        $count = $this->eventCount();
        $category = $this->alert->rule_category ?? ($this->alert->inbound_payload['rule']['category'] ?? null);

        return match ($category) {
            'authentication' => $count ? 'Login SSH dicoba '.$this->number($count).' kali' : 'Login SSH gagal berulang',
            'port_scan' => 'Pemindaian port dari luar',
            'web_attack' => $count ? 'Serangan web '.$this->number($count).' kali' : 'Probe halaman web',
            'service_anomaly' => 'Layanan berperilaku tidak biasa',
            'vulnerability' => 'Versi software rentan ditemukan',
            'policy_drift' => 'Konfigurasi keamanan berubah',
            default => (string) ($this->contract['alert_summary']['rule_name'] ?? $this->alert->rule_name),
        };
    }

    public function ruleName(): string
    {
        return (string) ($this->contract['alert_summary']['rule_name'] ?? $this->alert->rule_name);
    }

    public function host(): string
    {
        return (string) ($this->contract['alert_summary']['host_alias'] ?? $this->alert->host_alias);
    }

    /** The source IP, or what the empty cell means (design.md §4.6: no "-"). */
    public function sourceIp(): string
    {
        return (string) ($this->contract['alert_summary']['src_ip'] ?? $this->alert->src_ip ?? '') ?: 'tidak ada IP sumber';
    }

    public function hasSourceIp(): bool
    {
        return ($this->contract['alert_summary']['src_ip'] ?? $this->alert->src_ip) !== null;
    }

    public function dispositionLabel(): ?string
    {
        $d = $this->investigation()['disposition'] ?? null;

        return $d ? (self::DISPOSITIONS[$d] ?? Str::headline($d)) : null;
    }

    public function summary(): ?string
    {
        $text = $this->investigation()['executive_summary'] ?? $this->escalation()['summary'] ?? null;

        return $text ?: null;
    }

    /** @return list<array<string, mixed>> */
    public function findings(): array
    {
        return array_values($this->investigation()['findings'] ?? []);
    }

    /**
     * Every evidence reference with the finding it backs, deduplicated by digest + byte range.
     *
     * @return list<array<string, mixed>>
     */
    public function evidence(): array
    {
        $rows = [];
        foreach ($this->findings() as $finding) {
            foreach ($finding['evidence_refs'] ?? [] as $ref) {
                $key = ($ref['artifact_sha256'] ?? '').':'.($ref['byte_start'] ?? '').'-'.($ref['byte_end'] ?? '');
                // Optional keys default here, so the page renders a partial evidence reference.
                $rows[$key] ??= $ref + ['artifact_sha256' => '', 'provider' => '', 'byte_start' => null, 'byte_end' => null, 'findings' => []];
                $rows[$key]['findings'][] = $finding['title'] ?? $finding['id'] ?? '';
            }
        }

        return array_values($rows);
    }

    /** @return list<array<string, mixed>> */
    public function actions(): array
    {
        return array_values($this->escalation()['proposed_actions'] ?? []);
    }

    /**
     * What became of an action once the owner decided, read from its latest execution receipt
     * (ActionExecutionService, the stale-claim reaper). Null when nothing ran yet, so the plain
     * approval state stands. `detail` is the backend's own summary, shown only under Detail teknis.
     *
     * @param  array<string, mixed>  $action
     * @return array{state: string, text: string, detail: ?string, ok: bool, verify: bool}|null
     */
    public function outcome(array $action): ?array
    {
        $receipt = collect(is_array($this->alert->action_receipts) ? $this->alert->action_receipts : [])
            ->filter(fn ($r) => is_array($r) && ($r['action_id'] ?? null) === ($action['action_id'] ?? false) && ! isset($r['rollback_id']))
            ->last();
        if ($receipt === null) {
            return null;
        }

        $status = (string) ($receipt['status'] ?? '');
        $reasons = array_values(array_filter((array) ($receipt['policy_reasons'] ?? []), 'is_string'));
        $has = fn (string ...$r) => array_intersect($r, $reasons) !== [];
        $detail = is_string($receipt['output_summary'] ?? null) && $receipt['output_summary'] !== '' ? $receipt['output_summary'] : null;

        [$state, $text, $ok] = match (true) {
            $status === 'executed' => [
                'Sudah dijalankan',
                ($action['approval_status'] ?? null) === 'approved' ? 'Kamu izinkan, dan AEGIS sudah menjalankannya.' : 'AEGIS sudah menjalankannya.',
                true,
            ],
            in_array($status, ['executing', 'claimed'], true) => ['Sedang dijalankan', 'AEGIS sedang menjalankan tindakan ini. Muat ulang halaman sebentar lagi untuk melihat hasilnya.', true],
            $has('approval_hmac_secret_missing') => ['Belum bisa dijalankan', 'AEGIS belum disiapkan untuk menjalankan tindakan: HARNESS_APPROVAL_HMAC_SECRET belum diatur. Minta pengelola AEGIS mengaturnya, lalu minta izin baru.', false],
            $has('user_scope_missing') => ['Belum bisa dijalankan', 'Server ini belum terverifikasi, jadi AEGIS tidak boleh menjalankan tindakan di sana. Verifikasi server dulu, lalu minta izin baru.', false],
            $has('worker_claim_stale') => ['Terhenti di tengah jalan', 'Proses AEGIS berhenti sebelum tindakan selesai. Cek kondisi server, lalu minta AI memeriksa ulang kejadian ini untuk minta izin baru.', false],
            $status === 'expired' || $has('approval_expired', 'action_proposal_expired') => ['Izin kedaluwarsa', 'Izin hanya berlaku 15 menit, jadi tindakan ini tidak dijalankan. Minta AI memeriksa ulang kejadian ini.', false],
            $has('approval_already_consumed', 'action_already_executed') => ['Sudah dipakai', 'Izin ini sudah dipakai sekali dan tidak bisa dipakai lagi. Minta izin baru kalau tindakan ini masih perlu.', false],
            $status === 'failed' => ['Gagal dijalankan', 'AEGIS mencoba menjalankannya tetapi gagal. Cek kondisi server; detailnya ada di log AEGIS.', false],
            default => ['Tidak dijalankan', 'Aturan AEGIS menolak menjalankan tindakan ini.', false],
        };

        return ['state' => $state, 'text' => $text, 'detail' => $ok ? null : $detail, 'ok' => $ok, 'verify' => $has('user_scope_missing')];
    }

    /** @return list<array<string, mixed>> */
    public function pendingActions(): array
    {
        return array_values(array_filter($this->actions(), fn ($a) => ($a['approval_status'] ?? null) === 'pending'));
    }

    /**
     * Tier 3: a step the owner runs themselves. It has no execution path, so the page never offers
     * an approve or execute button for it (UI-01, GOV-01).
     *
     * @param  array<string, mixed>  $action
     */
    public static function isAdvisory(array $action): bool
    {
        return ($action['approval_status'] ?? null) === 'advisory'
            || ($action['risk_level'] ?? null) === 'HIGH'
            || ($action['policy_verdict'] ?? null) === 'deny';
    }

    /**
     * Tier 1/2 action waiting for the owner: the only kind that gets Izinkan / Tolak.
     *
     * @param  array<string, mixed>  $action
     */
    public static function awaitsApproval(array $action): bool
    {
        return ($action['approval_status'] ?? null) === 'pending' && ! self::isAdvisory($action);
    }

    /**
     * The SHA-256 the approval is bound to (APR-02): the same canonical hash the resolve endpoint
     * recomputes, so a parameter changed after the page was rendered is refused.
     *
     * @param  array<string, mixed>  $action
     */
    public function argsHash(array $action): string
    {
        return ActionApproval::computeArgsHash(
            (string) ($action['action_type'] ?? ''),
            (string) ($action['target_alias'] ?? $this->alert->host_alias),
            is_array($action['parameters'] ?? null) ? $action['parameters'] : [],
        );
    }

    /**
     * Minutes until a temporary block is rolled back automatically, or null when the action has no
     * automatic rollback (mirrors ActionApprovalService::resolveRollbackTtlSeconds()).
     *
     * @param  array<string, mixed>  $action
     */
    public static function rollbackMinutes(array $action): ?int
    {
        if (($action['action_type'] ?? null) !== 'block_source_ip') {
            return null;
        }

        return (int) ($action['parameters']['duration_minutes'] ?? 60);
    }

    /** @return list<array<string, mixed>> */
    public function crossChecks(): array
    {
        return array_values($this->investigation()['cross_checks'] ?? []);
    }

    /** @return list<array<string, mixed>> */
    public function evidenceGaps(): array
    {
        return array_values($this->investigation()['evidence_gaps'] ?? []);
    }

    /** @return array<string, mixed>|null */
    public function integrity(): ?array
    {
        return $this->investigation()['integrity'] ?? null;
    }

    public function error(): ?string
    {
        return $this->contract['error'] ?? $this->alert->error_message;
    }

    /**
     * Steps for the timeline (design.md §4.9): done | now | todo, with a layer tag.
     *
     * @return list<array{title: string, tag: ?string, time: ?string, text: string, state: string}>
     */
    public function timeline(): array
    {
        $status = $this->pipelineStatus();
        $inv = $this->investigation();
        $resolved = $this->group() === self::GROUP_DONE;
        $investigated = $inv !== null || in_array($status, ['filtered_noise', 'out_of_scope', 'awaiting_review', 'awaiting_approval', 'handled', 'failed'], true);
        $processedAt = $this->alert->processed_at ?? $this->parseTime($this->contract['processed_at'] ?? null);

        $steps = [[
            'title' => 'Terdeteksi',
            'tag' => 'SIEM',
            'time' => $this->clock($this->alert->detected_at),
            'text' => $this->ruleName().' di '.$this->host().'.',
            'state' => 'done',
        ]];

        $steps[] = [
            'title' => 'Diperiksa',
            'tag' => 'AI',
            'time' => $investigated ? $this->clock($processedAt) : null,
            'text' => match (true) {
                $status === 'queued' => 'Menunggu giliran diperiksa AI.',
                $status === 'investigating' => 'AI sedang mengumpulkan dan mencocokkan bukti.',
                $status === 'failed' => 'Pemeriksaan berhenti: '.($this->error() ?: 'alasan tidak tercatat').'.',
                $inv !== null => ($this->dispositionLabel() ?? 'Selesai diperiksa').'. '.count($this->findings()).' temuan, '.count($this->evidence()).' bukti.',
                default => 'Selesai diperiksa.',
            },
            'state' => $investigated ? 'done' : 'now',
        ];

        if ($investigated && ! $resolved) {
            $filtered = $this->group() === self::GROUP_FILTERED;
            $steps[] = [
                'title' => $filtered ? 'Disaring AI' : 'Menunggu tindakanmu',
                'tag' => $filtered ? 'AI' : null,
                'time' => $filtered ? $this->clock($processedAt) : 'sekarang',
                'text' => $this->reason().'.',
                'state' => $filtered ? 'done' : 'now',
            ];
        }

        $steps[] = [
            'title' => 'Selesai',
            'tag' => null,
            'time' => $resolved ? $this->clock($this->alert->owner_resolved_at) : null,
            'text' => $resolved ? $this->reason().'.' : 'Tandai selesai setelah langkah perbaikan beres.',
            'state' => $resolved ? 'done' : 'todo',
        ];

        return $steps;
    }

    /** "Hari ini 14.02", "Kemarin 22.10", "Kam 23.58", or a date for anything older than a week. */
    public function timeLabel(?CarbonInterface $now = null): string
    {
        $at = $this->alert->detected_at?->copy()->setTimezone(config('app.timezone'));
        if ($at === null) {
            return 'waktu tidak tercatat';
        }
        $now = ($now ?? now())->copy()->setTimezone(config('app.timezone'));
        $clock = $at->format('H.i');

        return match (true) {
            $at->isSameDay($now) => 'Hari ini '.$clock,
            $at->isSameDay($now->copy()->subDay()) => 'Kemarin '.$clock,
            $at->greaterThan($now->copy()->subDays(7)) => self::DAYS[$at->dayOfWeek].' '.$clock,
            default => $at->format('j/n').' '.$clock,
        };
    }

    public function clock(?CarbonInterface $at): ?string
    {
        return $at?->copy()->setTimezone(config('app.timezone'))->format('H.i');
    }

    public function number(int $n): string
    {
        return number_format($n, 0, ',', '.');
    }

    private function eventCount(): ?int
    {
        $count = $this->alert->inbound_payload['evidence_context']['event_count'] ?? null;

        return is_int($count) && $count > 0 ? $count : null;
    }

    private function pendingCountReason(): string
    {
        $n = count($this->pendingActions());

        return $n > 0 ? "AI minta izin untuk {$n} tindakan" : 'AI minta izinmu';
    }

    /** First sentence of the AI's summary, short enough for a 12px line under the status. */
    private function filterReason(): string
    {
        $summary = $this->summary();
        if ($summary === null) {
            return 'AI menilai bukan ancaman';
        }
        // First clause only: up to the first sentence end or colon.
        $first = preg_split('/(?<=[.:;])\s/', $summary, 2)[0];

        return Str::limit(rtrim($first, '.:;'), 60, '…');
    }

    private function parseTime(mixed $value): ?CarbonInterface
    {
        return is_string($value) && $value !== '' ? Carbon::parse($value) : null;
    }
}
