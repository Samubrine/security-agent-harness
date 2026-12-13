<?php

namespace App\Http\Controllers;

use App\Models\IngestToken;
use App\Models\SecurityAlert;
use App\Models\Server;
use App\Models\User;
use App\Support\AlertPresenter;
use App\Support\SecurityScore;
use App\Support\ServerCandidates;
use Illuminate\Http\Request;
use Illuminate\Support\Collection;
use Illuminate\View\View;

/**
 * Beranda (design.md §7): what needs the owner now, what the AI filtered and why, and how
 * busy the window was. Every number comes from the owner's own alerts in the chosen window.
 *
 * Skor keamanan is computed by SecurityScore from the owner's alerts right now, not the window.
 */
class DashboardController extends Controller
{
    private const TASK_LIMIT = 5;

    private const FILTERED_LIMIT = 5;

    private const RISK_ORDER = ['tinggi' => 0, 'sedang' => 1, 'rendah' => 2];

    public const ATTACK_LABELS = [
        'ssh' => 'Brute force SSH',
        'port' => 'Pemindaian port',
        'web' => 'Probe web',
        'lainnya' => 'Lainnya',
    ];

    private const DAYS = ['Min', 'Sen', 'Sel', 'Rab', 'Kam', 'Jum', 'Sab'];

    public function __invoke(Request $request): View
    {
        if ($welcome = $this->firstUse($request->user())) {
            return view('dashboard.welcome', $welcome + [
                'firstName' => $this->firstName($request->user()->name),
                'candidates' => $welcome['serverDone'] ? [] : ServerCandidates::for($request->user(), $request->ip()),
                'server' => Server::whereBelongsTo($request->user())->latest('id')->first(),
            ]);
        }

        $window = AlertController::window($request);
        $all = SecurityAlert::whereBelongsTo($request->user())
            ->where('detected_at', '>=', AlertController::since($window))
            ->latest('detected_at')
            ->get()
            ->map(fn (SecurityAlert $a) => AlertPresenter::for($a));

        $open = $all->filter(fn (AlertPresenter $p) => $p->needsAction())
            ->sortBy([
                fn ($a, $b) => self::RISK_ORDER[$a->risk()] <=> self::RISK_ORDER[$b->risk()],
                fn ($a, $b) => $b->alert->detected_at <=> $a->alert->detected_at,
            ])->values();
        $filtered = $all->filter(fn (AlertPresenter $p) => $p->group() === AlertPresenter::GROUP_FILTERED)->values();
        $score = SecurityScore::for($request->user());

        // One task per problem: repeats of the same event on the same server are one row, opened
        // at the newest, with what handling all of them would add to the score.
        $tasks = $open->groupBy(fn (AlertPresenter $p) => $p->title().'|'.$p->host())
            ->take(self::TASK_LIMIT)
            ->map(fn (Collection $same) => [
                'alert' => $same->first(),
                'count' => $same->count(),
                'gain' => $score->gainFrom($request->user(), $same->map(fn (AlertPresenter $p) => $p->alert->id)->all()),
            ])->values();

        return view('dashboard.index', [
            'window' => $window,
            'firstName' => $this->firstName($request->user()->name),
            'greeting' => $this->greeting(),
            'totals' => [
                'all' => $all->count(),
                'open' => $open->count(),
                'high' => $open->filter(fn ($p) => $p->risk() === 'tinggi')->count(),
                'medium' => $open->filter(fn ($p) => $p->risk() === 'sedang')->count(),
                'filtered' => $filtered->count(),
            ],
            'tasks' => $tasks,
            'taskAlerts' => $tasks->sum('count'),
            'recentFiltered' => $filtered->take(self::FILTERED_LIMIT),
            'activity' => $this->activity($all, $window),
            'attacks' => $this->attacks($all),
            'score' => $score,
        ]);
    }

    /**
     * Pemakaian pertama (design.md §5): until a server is registered and sending logs, Beranda
     * is a short guide instead of a page of zeros. Once any alert exists the normal page shows.
     *
     * @return array{serverDone: bool, logDone: bool}|null
     */
    private function firstUse(User $user): ?array
    {
        if (SecurityAlert::whereBelongsTo($user)->exists()) {
            return null;
        }
        $serverDone = Server::whereBelongsTo($user)->exists();
        $logDone = IngestToken::where('user_id', $user->id)->whereNull('revoked_at')->exists();

        return $serverDone && $logDone ? null : ['serverDone' => $serverDone, 'logDone' => $logDone];
    }

    private function firstName(string $name): string
    {
        $clean = trim(preg_replace('/\s*\(.*\)/', '', $name));

        return explode(' ', $clean)[0] ?: $name;
    }

    private function greeting(): string
    {
        $hour = (int) now()->setTimezone(config('app.timezone'))->format('G');

        return match (true) {
            $hour >= 4 && $hour < 11 => 'Selamat pagi',
            $hour >= 11 && $hour < 15 => 'Selamat siang',
            $hour >= 15 && $hour < 18 => 'Selamat sore',
            default => 'Selamat malam',
        };
    }

    /**
     * Alerts per bucket: 4-hour blocks for Hari ini, days otherwise. The busiest bucket is the
     * one marked in teal (design.md §4.12).
     *
     * @param  Collection<int, AlertPresenter>  $all
     * @return array{bars: list<array{label: string, tip: string, count: int, peak: bool}>, max: int, half: int, total: int}
     */
    private function activity(Collection $all, string $window): array
    {
        $tz = config('app.timezone');
        $now = now()->setTimezone($tz);
        $buckets = [];

        if ($window === 'hari-ini') {
            foreach (range(0, 20, 4) as $hour) {
                $buckets[sprintf('%02d', $hour)] = ['label' => sprintf('%02d.00', $hour), 'tip' => sprintf('%02d.00–%02d.00', $hour, $hour + 4), 'count' => 0];
            }
            $key = fn ($at) => sprintf('%02d', intdiv((int) $at->format('G'), 4) * 4);
        } else {
            $days = $window === '30-hari' ? 30 : 7;
            for ($i = $days - 1; $i >= 0; $i--) {
                $day = $now->copy()->subDays($i);
                $label = $days === 7 ? self::DAYS[$day->dayOfWeek] : ($i % 5 === 0 ? $day->format('j/n') : '');
                $buckets[$day->format('Y-m-d')] = ['label' => $label, 'tip' => ($i === 0 ? 'Hari ini' : self::DAYS[$day->dayOfWeek]).' '.$day->format('j/n'), 'count' => 0];
            }
            $key = fn ($at) => $at->format('Y-m-d');
        }

        foreach ($all as $p) {
            $at = $p->alert->detected_at?->copy()->setTimezone($tz);
            if ($at !== null && isset($buckets[$k = $key($at)])) {
                $buckets[$k]['count']++;
            }
        }

        $peak = max(array_column($buckets, 'count'));
        $max = max(2, (int) ceil($peak / 2) * 2);
        $bars = [];
        $marked = false;
        foreach ($buckets as $bucket) {
            $isPeak = ! $marked && $peak > 0 && $bucket['count'] === $peak;
            $marked = $marked || $isPeak;
            $bars[] = $bucket + ['peak' => $isPeak];
        }

        return ['bars' => $bars, 'max' => $max, 'half' => intdiv($max, 2), 'total' => $all->count()];
    }

    /**
     * Share of each attack type, rounded so the legend adds up to 100%.
     *
     * @param  Collection<int, AlertPresenter>  $all
     * @return list<array{key: string, label: string, count: int, percent: int}>
     */
    private function attacks(Collection $all): array
    {
        $total = $all->count();
        if ($total === 0) {
            return [];
        }

        $counts = $all->countBy(fn (AlertPresenter $p) => $p->attackType());
        $rows = [];
        foreach (self::ATTACK_LABELS as $key => $label) {
            if (($counts[$key] ?? 0) > 0) {
                $exact = $counts[$key] * 100 / $total;
                $rows[] = ['key' => $key, 'label' => $label, 'count' => $counts[$key], 'percent' => (int) floor($exact), 'rest' => $exact - floor($exact)];
            }
        }

        // Largest remainder: hand out the missing points to the biggest leftovers.
        $missing = 100 - array_sum(array_column($rows, 'percent'));
        $order = array_keys($rows);
        usort($order, fn ($a, $b) => $rows[$b]['rest'] <=> $rows[$a]['rest']);
        foreach (array_slice($order, 0, $missing) as $i) {
            $rows[$i]['percent']++;
        }

        return array_map(fn ($r) => array_diff_key($r, ['rest' => true]), $rows);
    }
}
