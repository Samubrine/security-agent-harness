<?php

namespace App\Http\Controllers;

use App\Models\SecurityAlert;
use App\Support\AlertPresenter;
use App\Support\Audit;
use Carbon\CarbonInterface;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Pagination\LengthAwarePaginator;
use Illuminate\Support\Collection;
use Illuminate\Validation\ValidationException;
use Illuminate\View\View;

/**
 * Daftar alert and Detail kejadian (#12). Every query starts from the signed-in owner's alerts
 * (AUTHZ-01..04): another owner's alert is a 404, never a 403, so its existence is not revealed.
 */
class AlertController extends Controller
{
    public const WINDOWS = ['hari-ini' => 'Hari ini', '7-hari' => '7 hari', '30-hari' => '30 hari'];

    private const PER_PAGE = 10;

    public function index(Request $request): View
    {
        $window = self::window($request);
        $filters = [
            'risiko' => $this->pick($request, 'risiko', array_keys(AlertPresenter::RISK_LABELS)),
            'status' => $this->pick($request, 'status', array_keys(AlertPresenter::GROUP_LABELS)),
            'server' => $request->query('server') ?: null,
        ];

        $since = self::since($window);

        // One source for every number on the page: the counts, the subtitle and the table all
        // come from this collection (design.md §8).
        $all = SecurityAlert::whereBelongsTo($request->user())
            ->where('detected_at', '>=', $since)
            ->latest('detected_at')
            ->get()
            ->map(fn (SecurityAlert $a) => AlertPresenter::for($a));

        $servers = $all->map->host()->unique()->sort()->values();
        if ($filters['server'] !== null && ! $servers->contains($filters['server'])) {
            $filters['server'] = null;
        }

        $matches = fn (AlertPresenter $p, array $except = []) => ($filters['risiko'] === null || in_array('risiko', $except, true) || $p->risk() === $filters['risiko'])
            && ($filters['status'] === null || in_array('status', $except, true) || $p->group() === $filters['status'])
            && ($filters['server'] === null || in_array('server', $except, true) || $p->host() === $filters['server']);

        // Each pill counts what you would see if you clicked it, keeping the other two filters.
        $counts = [
            'risiko' => $this->countBy($all->filter(fn ($p) => $matches($p, ['risiko'])), fn ($p) => $p->risk()),
            'status' => $this->countBy($all->filter(fn ($p) => $matches($p, ['status'])), fn ($p) => $p->group()),
            'server' => $this->countBy($all->filter(fn ($p) => $matches($p, ['server'])), fn ($p) => $p->host()),
        ];

        $visible = $all->filter(fn ($p) => $matches($p))->values();
        $page = max(1, (int) $request->query('page', 1));
        $paginator = new LengthAwarePaginator(
            $visible->forPage($page, self::PER_PAGE)->values(),
            $visible->count(),
            self::PER_PAGE,
            $page,
            ['path' => $request->url(), 'query' => $request->except('page')],
        );

        return view('alerts.index', [
            'alerts' => $paginator,
            'filters' => $filters,
            'window' => $window,
            'counts' => $counts,
            'servers' => $servers,
            'totals' => [
                'all' => $all->count(),
                'open' => $all->filter(fn ($p) => $p->group() === AlertPresenter::GROUP_OPEN)->count(),
                'filtered' => $all->filter(fn ($p) => $p->group() === AlertPresenter::GROUP_FILTERED)->count(),
            ],
        ]);
    }

    /** The ?waktu= window, defaulting to 7 hari. Shared with Beranda. */
    public static function window(Request $request): string
    {
        $value = $request->query('waktu');

        return is_string($value) && array_key_exists($value, self::WINDOWS) ? $value : '7-hari';
    }

    public static function since(string $window): CarbonInterface
    {
        return match ($window) {
            'hari-ini' => now()->startOfDay(),
            '30-hari' => now()->subDays(30),
            default => now()->subDays(7),
        };
    }

    public function show(Request $request, int $alert): View
    {
        $model = $this->owned($request, $alert, 'view');

        return view('alerts.show', ['p' => AlertPresenter::for($model)]);
    }

    /** Tandai selesai / Bukan ancaman / Tandai ancaman (on an AI-filtered alert), or open it again. */
    public function resolve(Request $request, int $alert): RedirectResponse
    {
        $model = $this->owned($request, $alert, 'resolve');
        $validated = $request->validate([
            'resolution' => ['required', 'in:'.implode(',', [...SecurityAlert::RESOLUTIONS, SecurityAlert::MARKED_THREAT, 'reopen'])],
        ]);

        // Tandai ancaman only overrides the AI's own verdict: it is offered, and accepted, only on
        // an alert the AI filtered out that the owner has not resolved yet.
        if ($validated['resolution'] === SecurityAlert::MARKED_THREAT
            && ($model->owner_resolution !== null || AlertPresenter::for($model)->group() !== AlertPresenter::GROUP_FILTERED)) {
            throw ValidationException::withMessages(['resolution' => 'Hanya alert yang disaring AI yang bisa ditandai ancaman.']);
        }

        $reopen = $validated['resolution'] === 'reopen';
        $model->forceFill([
            'owner_resolution' => $reopen ? null : $validated['resolution'],
            'owner_resolved_at' => $reopen ? null : now(),
        ])->save();

        // AUD-01: every owner triage decision, including overriding the AI's verdict, is audited.
        Audit::record('alert.resolution.updated', $request->user()->id, 'user', $model, [
            'alert_id' => $model->alert_id,
            'resolution' => $validated['resolution'],
        ]);

        $message = match ($validated['resolution']) {
            'resolved' => 'Alert ditandai selesai.',
            'not_a_threat' => 'Alert ditandai bukan ancaman.',
            SecurityAlert::MARKED_THREAT => 'Alert ditandai ancaman. Sekarang ada di daftar yang perlu kamu tangani.',
            default => 'Alert dibuka lagi.',
        };

        return redirect()->route('alerts.show', $model->id)->with('status', $message);
    }

    /**
     * The owner's alert, checked against SecurityAlertPolicy (AUTHZ-02). Another owner's alert is
     * a 404, never a 403, so its existence is not revealed (AUTHZ-04).
     *
     * @param  'view'|'resolve'  $ability
     */
    private function owned(Request $request, int $id, string $ability): SecurityAlert
    {
        $alert = SecurityAlert::whereBelongsTo($request->user())->whereKey($id)->firstOrFail();
        abort_unless($request->user()->can($ability, $alert), 404);

        return $alert;
    }

    /** @param list<string> $allowed */
    private function pick(Request $request, string $key, array $allowed): ?string
    {
        $value = $request->query($key);

        return in_array($value, $allowed, true) ? $value : null;
    }

    /** @return array<string, int> */
    private function countBy(Collection $items, callable $key): array
    {
        return $items->countBy($key)->all();
    }
}
