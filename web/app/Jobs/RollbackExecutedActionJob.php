<?php

namespace App\Jobs;

use App\Models\SecurityAlert;
use App\Services\ActionExecutionService;
use Illuminate\Contracts\Queue\ShouldBeUnique;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;

/**
 * Delayed automatic Tier 2 rollback job dispatched at `ttl_seconds` after execution (GOV-04, #49 H-05).
 */
class RollbackExecutedActionJob implements ShouldBeUnique, ShouldQueue
{
    use Queueable;

    public int $tries = 1;

    public int $timeout = 180;

    public function __construct(
        public readonly int $securityAlertId,
        public readonly string $receiptId,
        public readonly bool $dryRun = true,
    ) {}

    public function uniqueId(): string
    {
        return 'rollback-action-'.$this->securityAlertId.'-'.$this->receiptId;
    }

    public function handle(ActionExecutionService $service): void
    {
        $alert = SecurityAlert::find($this->securityAlertId);
        if ($alert === null) {
            return;
        }

        $service->rollbackExecuted(
            alert: $alert,
            receiptId: $this->receiptId,
            dryRun: $this->dryRun,
        );
    }
}
