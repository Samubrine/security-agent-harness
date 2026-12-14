<?php

namespace App\Support;

use App\Models\IngestToken;
use App\Models\SecurityAlert;
use App\Models\User;
use Carbon\CarbonInterface;
use Illuminate\Support\Collection;

/**
 * Skor keamanan on Beranda: how safe the owner's servers are right now, 0 to 100.
 *
 * Read-only. It only reads the owner's alerts and ingest tokens; it writes nothing and changes
 * no backend behaviour. It starts at 100 and subtracts points for what is still waiting for the
 * owner, so the number goes back up as alerts are handled:
 *
 *   - each open high/critical alert     -15  (at most -45)
 *   - each open medium alert            -6   (at most -24)
 *   - each open low alert               -2   (at most -8)
 *   - each open high alert left > 24 h  -5   (at most -15)
 *   - attack pressure, last 7 days      -1 per 25 alerts, filtered noise included (at most -8)
 *
 * Grades: 80 and up Baik, 60 to 79 Cukup, under 60 Buruk. Alerts the owner resolved or the AI
 * filtered never lower the score, except through the small pressure term. An owner with no
 * connected server and no alert gets no score at all, rather than a 100 that means nothing.
 */
final class SecurityScore
{
    public const RULES = [
        'tinggi' => ['points' => 15, 'cap' => 45, 'label' => 'alert tinggi belum ditangani'],
        'sedang' => ['points' => 6, 'cap' => 24, 'label' => 'alert sedang belum ditangani'],
        'rendah' => ['points' => 2, 'cap' => 8, 'label' => 'alert rendah belum ditangani'],
    ];

    public const STALE_HOURS = 24;

    public const STALE_POINTS = 5;

    public const STALE_CAP = 15;

    public const PRESSURE_PER = 25;

    public const PRESSURE_CAP = 8;

    /**
     * @param  list<array{label: string, points: int}>  $deductions
     */
    private function __construct(
        public readonly ?int $value,
        public readonly array $deductions,
        private readonly ?Collection $alerts = null,
        private readonly bool $connected = false,
    ) {}

    /**
     * @param  list<int>  $assumeHandled  alert ids to count as handled, to show what fixing them is worth
     */
    public static function for(User $user, ?CarbonInterface $now = null, array $assumeHandled = []): self
    {
        return self::compute(
            SecurityAlert::whereBelongsTo($user)->get(),
            IngestToken::where('user_id', $user->id)->whereNull('revoked_at')->exists(),
            $now ?? now(),
            $assumeHandled,
        );
    }

    /**
     * @param  Collection<int, SecurityAlert>  $alerts
     * @param  list<int>  $assumeHandled
     */
    private static function compute(Collection $alerts, bool $connected, CarbonInterface $now, array $assumeHandled): self
    {
        if ($alerts->isEmpty() && ! $connected) {
            return new self(null, []);
        }

        $open = $alerts->map(fn (SecurityAlert $a) => AlertPresenter::for($a))
            ->filter(fn (AlertPresenter $p) => $p->needsAction() && ! in_array($p->alert->id, $assumeHandled, true));

        $deductions = [];
        foreach (self::RULES as $risk => $rule) {
            $count = $open->filter(fn (AlertPresenter $p) => $p->risk() === $risk)->count();
            if ($count > 0) {
                $deductions[] = ['label' => $count.' '.$rule['label'], 'points' => min($rule['cap'], $count * $rule['points'])];
            }
        }

        $stale = $open->filter(fn (AlertPresenter $p) => $p->risk() === 'tinggi'
            && $p->alert->detected_at?->lte($now->copy()->subHours(self::STALE_HOURS)))->count();
        if ($stale > 0) {
            $deductions[] = ['label' => $stale.' alert tinggi dibiarkan lebih dari '.self::STALE_HOURS.' jam', 'points' => min(self::STALE_CAP, $stale * self::STALE_POINTS)];
        }

        $recent = $alerts->filter(fn (SecurityAlert $a) => $a->detected_at?->gte($now->copy()->subDays(7)))->count();
        $pressure = min(self::PRESSURE_CAP, intdiv($recent, self::PRESSURE_PER));
        if ($pressure > 0) {
            $deductions[] = ['label' => $recent.' alert dalam 7 hari terakhir', 'points' => $pressure];
        }

        return new self(max(0, 100 - array_sum(array_column($deductions, 'points'))), $deductions, $alerts, $connected);
    }

    /**
     * Points the score would go up by if these alerts were handled. Caps can make it 0: handling
     * one of seven high alerts does not lift a capped deduction.
     *
     * @param  list<int>  $alertIds
     */
    public function gainFrom(User $user, array $alertIds, ?CarbonInterface $now = null): int
    {
        if ($this->value === null || $alertIds === []) {
            return 0;
        }

        // Reuses the alerts this score was computed from, so each task costs no extra query.
        $after = $this->alerts !== null
            ? self::compute($this->alerts, $this->connected, $now ?? now(), $alertIds)
            : self::for($user, $now, $alertIds);

        return max(0, (int) $after->value - $this->value);
    }

    public function hasValue(): bool
    {
        return $this->value !== null;
    }

    /** baik | cukup | buruk */
    public function grade(): ?string
    {
        return match (true) {
            $this->value === null => null,
            $this->value >= 80 => 'baik',
            $this->value >= 60 => 'cukup',
            default => 'buruk',
        };
    }

    public function gradeLabel(): ?string
    {
        return ['baik' => 'Baik', 'cukup' => 'Cukup', 'buruk' => 'Buruk'][$this->grade()] ?? null;
    }
}
