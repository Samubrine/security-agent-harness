<?php

namespace App\Jobs;

use App\Models\ActionApproval;
use App\Models\SecurityAlert;
use App\Services\ActionExecutionService;
use App\Support\Audit;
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

        // #57: Fail closed if the persisted ActionApproval row is missing — never fall back to trusting queue payload.
        if ($approvalModel === null) {
            Audit::record('action.execution.denied_missing_approval', $alert->user_id, 'system', $alert, [
                'alert_id' => $alert->alert_id,
                'action_id' => $this->actionId,
                'approval_id' => $approvalId !== '' ? $approvalId : null,
                'reason' => 'approval_record_not_found',
            ]);

            return;
        }

        $service->executeApproved(
            alert: $alert,
            actionId: $this->actionId,
            approvalRecord: $approvalModel,
            dryRun: $this->dryRun,
        );
    }
}
