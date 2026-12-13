<?php

namespace App\Agent;

use Illuminate\Support\Facades\Cache;

/**
 * Approvals the operator gave for the next harness run of a given skill and target.
 *
 * The harness asks a human before risky calls ("ask" verdicts). A web request cannot keep a
 * subprocess waiting for a click, so the first run fails closed (the call is declined and
 * recorded as a gap), the operator sees what was asked, and an approval is stored here for the
 * rerun. The answers are consumed once and passed to the harness as scripted answers in request
 * order; a request the operator never saw still gets "no" (the harness denies when answers run
 * out).
 *
 * Grants are keyed by user, skill and target and live in the cache with a short TTL, so they
 * survive the request boundary, never leak between operators, and never outlive the rerun window
 * (M-8). The ledger holds no per-process state, so it is safe in long-lived workers.
 */
class ApprovalLedger
{
    private const TTL_SECONDS = 900;

    /**
     * @param  list<bool>  $answers
     */
    public function grant(string $skill, ?string $target, array $answers, ?int $userId = null): void
    {
        $key = $this->key($skill, $target, $userId);
        if ($key === null) {
            return;
        }

        Cache::put($key, array_values($answers), self::TTL_SECONDS);
    }

    /**
     * @return list<bool>
     */
    public function take(string $skill, ?string $target, ?int $userId = null): array
    {
        $key = $this->key($skill, $target, $userId);
        if ($key === null) {
            return [];
        }

        $answers = Cache::pull($key);

        return is_array($answers) ? array_values(array_map('boolval', $answers)) : [];
    }

    private function key(string $skill, ?string $target, ?int $userId): ?string
    {
        $user = $userId ?? auth()->id();
        if ($user === null) {
            return null;
        }

        return 'approval-ledger:'.(string) $user.':'.hash('sha256', $skill.'|'.($target ?? '*'));
    }
}
