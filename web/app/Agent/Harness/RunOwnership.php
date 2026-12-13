<?php

namespace App\Agent\Harness;

use App\Models\InvestigationRun;

/**
 * Who owns which harness run (AUTHZ-01..04, D33).
 *
 * Run directories live in one shared folder, so the archive cannot tell whose run it is reading.
 * Every run that is started records its owner here, and RunArchive only shows runs owned by the
 * current owner: the user the agent is acting for, else the authenticated user. With no owner,
 * nothing is visible (fail closed).
 */
class RunOwnership
{
    private ?int $actingFor = null;

    public function userId(): ?int
    {
        return $this->actingFor ?? auth()->id();
    }

    /**
     * Run $callback on behalf of a user, e.g. while the chat agent answers in their session.
     *
     * @template T
     *
     * @param  callable(): T  $callback
     * @return T
     */
    public function actingFor(int $userId, callable $callback): mixed
    {
        $previous = $this->actingFor;
        $this->actingFor = $userId;
        try {
            return $callback();
        } finally {
            $this->actingFor = $previous;
        }
    }

    public function record(string $runId, string $source, ?int $userId = null): void
    {
        $userId ??= $this->userId();
        if ($userId === null) {
            return;
        }

        InvestigationRun::firstOrCreate(['run_id' => $runId], ['user_id' => $userId, 'source' => $source]);
    }

    public function owns(string $runId): bool
    {
        $userId = $this->userId();

        return $userId !== null
            && InvestigationRun::where('run_id', $runId)->where('user_id', $userId)->exists();
    }

    /**
     * @return array<string, true> run ids owned by the current owner
     */
    public function ownedRunIds(): array
    {
        $userId = $this->userId();
        if ($userId === null) {
            return [];
        }

        return array_fill_keys(InvestigationRun::where('user_id', $userId)->pluck('run_id')->all(), true);
    }
}
