<?php

namespace App\Jobs;

use App\Models\ActionApproval;
use App\Models\SecurityAlert;
use App\Services\ActionExecutionService;
use Illuminate\Contracts\Queue\ShouldBeUnique;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;

/**
 * Asynchronous Layer 3 bridge: executes an Owner-approved Tier 2 reversible containment
 * action via ActionExecutionService (`harness execute-action --json`) and persists the
 * immutable audit receipt on SecurityAlert.
 */
class ExecuteApprovedActionJob implements ShouldBeUnique, ShouldQueue
{
    use Queueable;

    public int $tries = 1;

    public int $timeout = 180;

    /**
     * @param  array<string, mixed>  $approvalRecord
     */
    public function __construct(
        public readonly int $securityAlertId,
        public readonly string $actionId,
        public readonly array $approvalRecord,
        public readonly bool $dryRun = true,
    ) {}

    public function uniqueId(): string
    {
        return 'execute-action-'.$this->securityAlertId.'-'.$this->actionId;
    }

    public function handle(ActionExecutionService $service): void
    {
        $alert = SecurityAlert::find($this->securityAlertId);
        if ($alert === null) {
            return;
        }

        $approvalId = isset($this->approvalRecord['approval_id']) ? (string) $this->approvalRecord['approval_id'] : '';
        $approvalModel = $approvalId !== '' ? ActionApproval::find($approvalId) : null;

        $service->executeApproved(
            alert: $alert,
            actionId: $this->actionId,
            approvalRecord: $approvalModel ?? $this->approvalRecord,
            dryRun: $this->dryRun,
            passwordConfirmed: (bool) ($this->approvalRecord['password_confirmed'] ?? false),
        );
    }
}
