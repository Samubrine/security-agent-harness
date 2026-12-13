<?php

namespace App\Services;

use App\Jobs\RollbackExecutedActionJob;
use App\Models\ActionApproval;
use App\Models\AuditLog;
use App\Models\SecurityAlert;
use Carbon\CarbonImmutable;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Process;
use Illuminate\Support\Str;

/**
 * Layer 3 Laravel Execution Bridge (Issue #13).
 *
 * Invoked after Owner approval resolution (Issue #14 handles auth/RBAC/password confirmation)
 * to execute allowlisted Tier 2 reversible containment actions via `harness execute-action`
 * and reverse them via `harness rollback-action`.
 *
 * Defense-in-depth invariants enforced here before spawning Python:
 *   - Tier 3 actions (`HIGH`, `harden_service_config`, `isolate_host`) are HARD-REFUSED (`T-09`).
 *   - Expired approvals (`expires_at` in the past) are rejected (`APR-03`).
 *   - Non-allowlisted templates or raw shell parameter keys are refused (`T-12`).
 *   - Execution and rollback receipts are persisted immutably in `security_alerts.action_receipts`
 *     while keeping `result_payload` strictly compliant with `investigation_result_v1.schema.json`.
 */
class ActionExecutionService
{
    /** @var list<string> */
    private const TIER3_ACTION_TYPES = [
        'harden_service_config',
        'isolate_host',
    ];

    /** @var list<string> */
    private const TIER2_ACTION_TYPES = [
        'block_source_ip',
        'revoke_user_session',
        'isolate_container',
        'stop_lab_service',
    ];

    /** @var list<string> */
    private const ALLOWLISTED_TIER2_TEMPLATES = [
        'block_ip_nftables',
        'block_ip_waf',
        'rate_limit_route',
        'revoke_session',
        'disable_compromised_account',
        'isolate_container',
        'stop_lab_service',
    ];

    /** @var list<string> */
    private const FORBIDDEN_SHELL_KEYS = [
        'cmd',
        'command',
        'shell',
        'script',
        'exec',
        'argv',
        'raw_command',
        'bash',
        'sh',
    ];

    /**
     * Execute an Owner-approved Tier 2 action and persist its immutable audit receipt.
     *
     * Each persisted ActionApproval is strictly single-use across both dry-run and live modes
     * (fail-closed): running in dry-run consumes the DB approval, so switching to live execution
     * requires a fresh Owner approval (#60). Configuration refusals such as a missing
     * `HARNESS_APPROVAL_HMAC_SECRET` are checked before claiming so they do not burn the approval.
     *
     * @param  ActionApproval|array<string, mixed>  $approvalRecord
     * @return array<string, mixed>
     */
    public function executeApproved(
        SecurityAlert $alert,
        string $actionId,
        ActionApproval|array $approvalRecord,
        bool $dryRun = true,
        ?bool $passwordConfirmed = null,
    ): array {
        $approvalModel = $approvalRecord instanceof ActionApproval ? $approvalRecord : null;
        // For persisted ActionApproval models, trust ONLY the DB password_confirmed_at stamp (never queue payload boolean).
        $effectivePasswordConfirmed = $approvalModel !== null
            ? $approvalModel->password_confirmed_at !== null
            : $passwordConfirmed;
        $approvalPayload = $approvalModel !== null
            ? $this->approvalModelToPayload($approvalModel, (bool) $effectivePasswordConfirmed)
            : $this->normalizeApprovalPayload($approvalRecord, $passwordConfirmed);

        if ($approvalModel !== null) {
            if (
                $approvalModel->security_alert_id !== $alert->id
                || $approvalModel->user_id !== $alert->user_id
                || $approvalModel->alert_id !== $alert->alert_id
                || $approvalModel->action_id !== $actionId
                || $approvalModel->decision !== 'approved'
            ) {
                return $this->recordLocalRefusal(
                    $alert,
                    actionId: $actionId,
                    actionType: (string) ($approvalModel->action_type ?? 'unknown'),
                    templateId: (string) ($approvalModel->parameters['template_id'] ?? 'unknown'),
                    tier: 2,
                    targetAlias: (string) ($approvalModel->target_alias ?? $alert->host_alias),
                    status: 'denied',
                    reasons: ['approval_ownership_or_decision_invalid'],
                    summary: 'Approval model does not match this alert, owner, action ID, or approved state.',
                    approvalId: (string) $approvalModel->id,
                    dryRun: $dryRun,
                );
            }

            // #60: Fail closed before claiming the approval row if live HMAC secret is missing,
            // so a worker misconfiguration does not burn the Owner's approval.
            if (! $dryRun && trim((string) (config('agent.harness.approval_hmac_secret') ?? '')) === '') {
                return $this->recordLocalRefusal(
                    $alert,
                    actionId: $actionId,
                    actionType: (string) ($approvalModel->action_type ?? 'unknown'),
                    templateId: (string) ($approvalModel->parameters['template_id'] ?? 'unknown'),
                    tier: 2,
                    targetAlias: (string) ($approvalModel->target_alias ?? $alert->host_alias),
                    status: 'denied',
                    reasons: ['approval_hmac_secret_missing'],
                    summary: 'Refusing non-dry-run Tier 2 execution without dedicated HARNESS_APPROVAL_HMAC_SECRET (#49 H-01).',
                    approvalId: (string) $approvalModel->id,
                    dryRun: $dryRun,
                );
            }

            // Atomically claim the approval row so two concurrent workers can never execute the same approval twice.
            $claimed = ActionApproval::whereKey($approvalModel->id)
                ->whereNull('execution_result')
                ->update([
                    'execution_result' => json_encode([
                        'status' => 'executing',
                        'claimed_at' => now()->utc()->toIso8601String(),
                    ]),
                ]);

            if ($claimed !== 1) {
                return $this->recordLocalRefusal(
                    $alert,
                    actionId: $actionId,
                    actionType: (string) ($approvalModel->action_type ?? 'unknown'),
                    templateId: (string) ($approvalModel->parameters['template_id'] ?? 'unknown'),
                    tier: 2,
                    targetAlias: (string) ($approvalModel->target_alias ?? $alert->host_alias),
                    status: 'denied',
                    reasons: ['approval_already_consumed'],
                    summary: "Approval {$approvalModel->id} has already been consumed.",
                    approvalId: (string) $approvalModel->id,
                    dryRun: $dryRun,
                );
            }
        }

        // Post-claim execution block: every exit path (including unexpected exceptions) MUST finalize
        // the approval row so execution_result is never left stuck at `executing` (#57).
        // Gate refusals after the claim intentionally consume the approval (fail-closed, single-use).
        $actionIndex = null;
        $actionType = (string) ($approvalModel?->action_type ?? 'unknown');
        $templateId = (string) ($approvalModel?->parameters['template_id'] ?? 'unknown');
        $targetAlias = (string) ($approvalModel?->target_alias ?? $alert->host_alias);
        $approvalId = (string) ($approvalPayload['approval_id'] ?? '');

        try {
            $resultPayload = is_array($alert->result_payload) ? $alert->result_payload : [];
            $proposedActions = $resultPayload['escalation']['proposed_actions'] ?? [];
            $actionIndex = $this->findActionIndex($proposedActions, $actionId);

            if ($actionIndex === null) {
                return $this->finalizeWithApprovalModel(
                    $approvalModel,
                    $this->recordLocalRefusal(
                        $alert,
                        actionId: $actionId,
                        actionType: 'unknown',
                        templateId: 'unknown',
                        tier: 3,
                        targetAlias: $alert->host_alias,
                        status: 'denied',
                        reasons: ['action_not_found'],
                        summary: "Proposed action {$actionId} was not found on alert {$alert->alert_id}.",
                        approvalId: $approvalId,
                        dryRun: $dryRun,
                    ),
                );
            }

            $action = $proposedActions[$actionIndex];
            $actionType = (string) ($action['action_type'] ?? '');
            $riskLevel = (string) ($action['risk_level'] ?? 'HIGH');
            $params = is_array($action['parameters'] ?? null) ? $action['parameters'] : [];
            $templateId = (string) ($params['template_id'] ?? '');
            $targetAlias = (string) ($action['target_alias'] ?? $alert->host_alias);

            // Gate 0 (#49 H-02): prevent re-executing an already-executed action on this alert.
            if (($action['execution_result']['status'] ?? null) === 'executed') {
                return $this->finalizeWithApprovalModel(
                    $approvalModel,
                    $this->recordLocalRefusal(
                        $alert,
                        actionId: $actionId,
                        actionType: $actionType,
                        templateId: $templateId ?: 'unknown',
                        tier: 2,
                        targetAlias: $targetAlias,
                        status: 'denied',
                        reasons: ['action_already_executed'],
                        summary: "Proposed action {$actionId} has already been executed (#49 H-02).",
                        approvalId: $approvalId,
                        dryRun: $dryRun,
                    ),
                );
            }

            // Gate 1 (T-09): Hard-refuse Tier 3 actions — zero execution path.
            if (
                $riskLevel === 'HIGH'
                || in_array($actionType, self::TIER3_ACTION_TYPES, true)
                || ((int) ($params['tier'] ?? 0)) === 3
            ) {
                return $this->finalizeWithApprovalModel(
                    $approvalModel,
                    $this->recordLocalRefusal(
                        $alert,
                        actionId: $actionId,
                        actionType: $actionType,
                        templateId: $templateId ?: 'advisory',
                        tier: 3,
                        targetAlias: $targetAlias,
                        status: 'denied',
                        reasons: ['tier3_no_execution_path', 'tier3_execution_refused'],
                        summary: 'Hard-refused (T-09): Tier 3 host-wide OS mutations have no system execution path.',
                        approvalId: $approvalId,
                        dryRun: $dryRun,
                        actionIndex: $actionIndex,
                    ),
                );
            }

            if (! in_array($actionType, self::TIER2_ACTION_TYPES, true)) {
                return $this->finalizeWithApprovalModel(
                    $approvalModel,
                    $this->recordLocalRefusal(
                        $alert,
                        actionId: $actionId,
                        actionType: $actionType,
                        templateId: $templateId ?: 'unknown',
                        tier: (int) ($params['tier'] ?? 0),
                        targetAlias: $targetAlias,
                        status: 'denied',
                        reasons: ['not_tier2_action'],
                        summary: "Only Tier 2 reversible containment actions can be executed via execute-action (got {$actionType}).",
                        approvalId: $approvalId,
                        dryRun: $dryRun,
                        actionIndex: $actionIndex,
                    ),
                );
            }

            // Gate 2 (T-12): Template allowlist & raw-shell guard.
            if (! in_array($templateId, self::ALLOWLISTED_TIER2_TEMPLATES, true)) {
                return $this->finalizeWithApprovalModel(
                    $approvalModel,
                    $this->recordLocalRefusal(
                        $alert,
                        actionId: $actionId,
                        actionType: $actionType,
                        templateId: $templateId ?: 'unknown',
                        tier: 2,
                        targetAlias: $targetAlias,
                        status: 'denied',
                        reasons: ['template_validation_failed', 'unknown_template_id'],
                        summary: "Denied (T-12): template_id '{$templateId}' is not on the Tier 2 allowlist.",
                        approvalId: $approvalId,
                        dryRun: $dryRun,
                        actionIndex: $actionIndex,
                    ),
                );
            }

            foreach (array_keys($params) as $key) {
                if (in_array(strtolower((string) $key), self::FORBIDDEN_SHELL_KEYS, true)) {
                    return $this->finalizeWithApprovalModel(
                        $approvalModel,
                        $this->recordLocalRefusal(
                            $alert,
                            actionId: $actionId,
                            actionType: $actionType,
                            templateId: $templateId,
                            tier: 2,
                            targetAlias: $targetAlias,
                            status: 'denied',
                            reasons: ['template_validation_failed', 'forbidden_raw_shell_parameter'],
                            summary: "Denied (T-12): forbidden raw shell parameter '{$key}' rejected.",
                            approvalId: $approvalId,
                            dryRun: $dryRun,
                            actionIndex: $actionIndex,
                        ),
                    );
                }
            }

            // Gate 3 (APR-01 / APR-03 / Issue #42): Enforce password confirmation, approval window <= 900s, and TTL expiry.
            if (($approvalPayload['password_confirmed'] ?? false) !== true) {
                return $this->finalizeWithApprovalModel(
                    $approvalModel,
                    $this->recordLocalRefusal(
                        $alert,
                        actionId: $actionId,
                        actionType: $actionType,
                        templateId: $templateId,
                        tier: 2,
                        targetAlias: $targetAlias,
                        status: 'denied',
                        reasons: ['password_reconfirmation_required'],
                        summary: 'Owner password re-confirmation is required before executing Tier 2 actions (AUTHN-07).',
                        approvalId: $approvalId,
                        dryRun: $dryRun,
                        actionIndex: $actionIndex,
                    ),
                );
            }

            $now = CarbonImmutable::now('UTC');
            $approvalDecided = $this->parseTimestamp($approvalPayload['decided_at'] ?? null);
            $approvalExpires = $this->parseTimestamp($approvalPayload['expires_at'] ?? null);
            if (
                $approvalDecided !== null
                && $approvalExpires !== null
                && ($approvalExpires->lessThanOrEqualTo($approvalDecided) || $approvalDecided->diffInSeconds($approvalExpires) > 900)
            ) {
                return $this->finalizeWithApprovalModel(
                    $approvalModel,
                    $this->recordLocalRefusal(
                        $alert,
                        actionId: $actionId,
                        actionType: $actionType,
                        templateId: $templateId,
                        tier: 2,
                        targetAlias: $targetAlias,
                        status: 'denied',
                        reasons: ['approval_ttl_exceeds_maximum'],
                        summary: 'Approval validity window exceeds the 15-minute maximum (APR-03).',
                        approvalId: $approvalId,
                        dryRun: $dryRun,
                        actionIndex: $actionIndex,
                    ),
                );
            }

            if ($approvalExpires === null || $now->greaterThan($approvalExpires)) {
                return $this->finalizeWithApprovalModel(
                    $approvalModel,
                    $this->recordLocalRefusal(
                        $alert,
                        actionId: $actionId,
                        actionType: $actionType,
                        templateId: $templateId,
                        tier: 2,
                        targetAlias: $targetAlias,
                        status: 'expired',
                        reasons: ['approval_expired'],
                        summary: 'Approval record TTL has elapsed (APR-03); request a fresh Owner approval.',
                        approvalId: $approvalId,
                        dryRun: $dryRun,
                        actionIndex: $actionIndex,
                    ),
                );
            }

            $actionExpires = $this->parseTimestamp($params['expires_at'] ?? null);
            if ($actionExpires !== null && $now->greaterThan($actionExpires)) {
                return $this->finalizeWithApprovalModel(
                    $approvalModel,
                    $this->recordLocalRefusal(
                        $alert,
                        actionId: $actionId,
                        actionType: $actionType,
                        templateId: $templateId,
                        tier: 2,
                        targetAlias: $targetAlias,
                        status: 'expired',
                        reasons: ['action_proposal_expired'],
                        summary: 'Proposed action TTL has elapsed; re-run Layer 2/3 before executing.',
                        approvalId: $approvalId,
                        dryRun: $dryRun,
                        actionIndex: $actionIndex,
                    ),
                );
            }

            // Delegate verified execution to `python -m harness.cli execute-action --json`.
            $receipt = $this->invokeHarnessExecute($alert, $action, $approvalPayload, $dryRun);
            $this->persistExecutionReceipt($alert, $actionIndex, $receipt);

            // #49 H-05: schedule automatic rollback at ttl_seconds on async queue drivers (avoid immediate sync reversal).
            if (
                config('queue.default') !== 'sync'
                && ($receipt['status'] ?? null) === 'executed'
                && is_string($receipt['receipt_id'] ?? null)
                && ($ttl = (int) ($receipt['ttl_seconds'] ?? 0)) > 0
            ) {
                RollbackExecutedActionJob::dispatch($alert->id, $receipt['receipt_id'], $dryRun)
                    ->delay(now()->addSeconds($ttl));
            }

            return $this->finalizeWithApprovalModel($approvalModel, $receipt);
        } catch (\Throwable $e) {
            $failedReceipt = $this->makeLocalReceipt(
                actionId: $actionId,
                alertId: $alert->alert_id,
                actionType: $actionType ?: 'unknown',
                templateId: $templateId ?: 'unknown',
                tier: 2,
                targetAlias: $targetAlias,
                status: 'failed',
                reasons: ['harness_execution_exception'],
                summary: Str::limit('Action execution failed unexpectedly: '.$e->getMessage(), 500),
                approvalId: $approvalId,
                dryRun: $dryRun,
            );

            try {
                if ($actionIndex !== null) {
                    $this->persistExecutionReceipt($alert, $actionIndex, $failedReceipt);
                } else {
                    $this->appendReceipt($alert, $failedReceipt);
                }
            } catch (\Throwable) {
                // Best-effort alert receipt persistence; still finalize the approval row below.
            }

            return $this->finalizeWithApprovalModel($approvalModel, $failedReceipt);
        }
    }

    /**
     * Roll back a previously executed Tier 2 action via `python -m harness.cli rollback-action --json`.
     *
     * @return array<string, mixed>
     */
    public function rollbackExecuted(
        SecurityAlert $alert,
        string $receiptId,
        bool $dryRun = true,
    ): array {
        // Atomically check and claim rollback under a DB row lock so concurrent workers cannot
        // double-rollback even without a shared Cache driver (#49 H-02, #57).
        $claim = DB::transaction(function () use ($alert, $receiptId, $dryRun): array {
            $locked = SecurityAlert::whereKey($alert->id)->lockForUpdate()->first();
            if ($locked === null) {
                return ['status' => 'missing'];
            }

            $receipts = is_array($locked->action_receipts) ? $locked->action_receipts : [];
            $targetReceipt = null;
            $alreadyRolledBack = false;
            foreach ($receipts as $entry) {
                if (($entry['receipt_id'] ?? null) === $receiptId && ($entry['status'] ?? null) === 'executed') {
                    $targetReceipt = $entry;
                }
                if (
                    ($entry['receipt_id'] ?? null) === $receiptId
                    && in_array($entry['status'] ?? null, ['rolled_back', 'rolling_back'], true)
                ) {
                    $alreadyRolledBack = true;
                }
            }

            if ($alreadyRolledBack) {
                $denied = $this->makeLocalRollbackReceipt(
                    receiptId: $receiptId,
                    actionId: (string) ($targetReceipt['action_id'] ?? 'unknown'),
                    targetAlias: (string) ($targetReceipt['target_alias'] ?? $locked->host_alias),
                    rollbackAction: (string) ($targetReceipt['rollback_action'] ?? 'none'),
                    status: 'denied',
                    reasons: ['receipt_already_rolled_back'],
                    summary: "Receipt {$receiptId} has already been rolled back (#49 H-02).",
                    dryRun: $dryRun,
                );
                $receipts[] = $denied;
                $locked->update(['action_receipts' => $receipts]);
                $this->recordAuditEvent($locked, $denied);

                return ['status' => 'denied', 'receipt' => $denied];
            }

            if ($targetReceipt === null) {
                $denied = $this->makeLocalRollbackReceipt(
                    receiptId: $receiptId,
                    actionId: 'unknown',
                    targetAlias: $locked->host_alias,
                    rollbackAction: 'none',
                    status: 'denied',
                    reasons: ['receipt_not_found_or_not_executed'],
                    summary: "Executed Tier 2 receipt {$receiptId} was not found on alert {$locked->alert_id}.",
                    dryRun: $dryRun,
                );
                $receipts[] = $denied;
                $locked->update(['action_receipts' => $receipts]);
                $this->recordAuditEvent($locked, $denied);

                return ['status' => 'denied', 'receipt' => $denied];
            }

            // Atomically write a `rolling_back` claim marker before releasing the DB row lock so a
            // second concurrent worker cannot slip through while the harness subprocess runs (#57).
            $claimId = 'rbk-claim-'.Str::lower(Str::random(10));
            $receipts[] = [
                'rollback_id' => $claimId,
                'receipt_id' => $receiptId,
                'action_id' => (string) ($targetReceipt['action_id'] ?? 'unknown'),
                'target_alias' => (string) ($targetReceipt['target_alias'] ?? $locked->host_alias),
                'rollback_action' => (string) ($targetReceipt['rollback_action'] ?? 'none'),
                'status' => 'rolling_back',
                'claimed_at' => now()->utc()->toIso8601String(),
                'dry_run' => $dryRun,
            ];
            $locked->update(['action_receipts' => $receipts]);

            return ['status' => 'claimed', 'target' => $targetReceipt, 'claim_id' => $claimId];
        });

        $alert->refresh();

        if ($claim['status'] === 'denied') {
            return $claim['receipt'];
        }
        if ($claim['status'] !== 'claimed') {
            return $this->makeLocalRollbackReceipt(
                receiptId: $receiptId,
                actionId: 'unknown',
                targetAlias: $alert->host_alias,
                rollbackAction: 'none',
                status: 'denied',
                reasons: ['receipt_not_found_or_not_executed'],
                summary: "Alert {$alert->alert_id} was not found.",
                dryRun: $dryRun,
            );
        }

        try {
            $rbReceipt = $this->invokeHarnessRollback($alert, $claim['target'], $dryRun);
        } catch (\Throwable $e) {
            $rbReceipt = $this->makeLocalRollbackReceipt(
                receiptId: $receiptId,
                actionId: (string) ($claim['target']['action_id'] ?? 'unknown'),
                targetAlias: (string) ($claim['target']['target_alias'] ?? $alert->host_alias),
                rollbackAction: (string) ($claim['target']['rollback_action'] ?? 'none'),
                status: 'failed',
                reasons: ['harness_rollback_exception'],
                summary: Str::limit('Rollback failed unexpectedly: '.$e->getMessage(), 500),
                dryRun: $dryRun,
            );
        }

        $this->finalizeRollbackClaim($alert, $claim['claim_id'], $rbReceipt);

        return $rbReceipt;
    }

    /**
     * Replace the temporary `rolling_back` claim marker with the final rollback receipt under row lock.
     *
     * @param  array<string, mixed>  $entry
     */
    private function finalizeRollbackClaim(SecurityAlert $alert, string $claimId, array $entry): void
    {
        DB::transaction(function () use ($alert, $claimId, $entry): void {
            $locked = SecurityAlert::whereKey($alert->id)->lockForUpdate()->first();
            if ($locked === null) {
                return;
            }
            $receipts = is_array($locked->action_receipts) ? $locked->action_receipts : [];
            $replaced = false;
            foreach ($receipts as $idx => $item) {
                if (($item['rollback_id'] ?? null) === $claimId) {
                    $receipts[$idx] = $entry;
                    $replaced = true;
                    break;
                }
            }
            if (! $replaced) {
                $receipts[] = $entry;
            }
            $locked->update(['action_receipts' => $receipts]);
            $this->recordAuditEvent($locked, $entry);
        });

        $alert->refresh();
    }

    /**
     * @param  array<string, mixed>  $action
     * @param  array<string, mixed>  $approvalRecord
     * @return array<string, mixed>
     */
    private function invokeHarnessExecute(
        SecurityAlert $alert,
        array $action,
        array $approvalRecord,
        bool $dryRun,
    ): array {
        $harness = config('agent.harness');
        $harnessRoot = (string) ($harness['root'] ?? base_path('../harness'));
        $workDir = storage_path('app/harness-actions');
        if (! is_dir($workDir)) {
            mkdir($workDir, 0775, true);
        }

        $suffix = Str::lower(Str::random(8));
        $actionFile = $workDir.DIRECTORY_SEPARATOR.'action-'.$suffix.'.json';
        $approvalFile = $workDir.DIRECTORY_SEPARATOR.'approval-'.$suffix.'.json';

        // Dedicated approval HMAC secret (never reuse APP_KEY). Fail closed for non-dry-run if unset.
        $hmacSecret = trim((string) (config('agent.harness.approval_hmac_secret') ?? ''));
        if (! $dryRun && $hmacSecret === '') {
            return $this->makeLocalReceipt(
                actionId: (string) ($action['action_id'] ?? 'unknown'),
                alertId: $alert->alert_id,
                actionType: (string) ($action['action_type'] ?? 'unknown'),
                templateId: (string) ($action['parameters']['template_id'] ?? 'unknown'),
                tier: 2,
                targetAlias: (string) ($action['target_alias'] ?? $alert->host_alias),
                status: 'denied',
                reasons: ['approval_hmac_secret_missing'],
                summary: 'Refusing non-dry-run Tier 2 execution without dedicated HARNESS_APPROVAL_HMAC_SECRET (#49 H-01).',
                approvalId: (string) ($approvalRecord['approval_id'] ?? ''),
                dryRun: $dryRun,
            );
        }
        if ($hmacSecret !== '') {
            $approvalRecord['approval_hmac'] = self::computeApprovalHmac($approvalRecord, $hmacSecret);
        }

        $scopePath = $this->resolveScopePath($alert);
        if ($scopePath === null) {
            return $this->makeLocalReceipt(
                actionId: (string) ($action['action_id'] ?? 'unknown'),
                alertId: $alert->alert_id,
                actionType: (string) ($action['action_type'] ?? 'unknown'),
                templateId: (string) ($action['parameters']['template_id'] ?? 'unknown'),
                tier: 2,
                targetAlias: (string) ($action['target_alias'] ?? $alert->host_alias),
                status: 'denied',
                reasons: ['user_scope_missing'],
                summary: 'Refusing execution: no minted per-user signed scope exists for this alert owner (OWN-03/OWN-04).',
                approvalId: (string) ($approvalRecord['approval_id'] ?? ''),
                dryRun: $dryRun,
            );
        }

        $stateDir = (string) ($harness['actions_state_dir'] ?? storage_path('app/harness-actions-state'));
        if (! is_dir($stateDir)) {
            mkdir($stateDir, 0775, true);
        }

        if (! is_dir($workDir)) {
            mkdir($workDir, 0775, true);
        }

        try {
            file_put_contents($actionFile, json_encode($action, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT));
            file_put_contents($approvalFile, json_encode($approvalRecord, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT));
            $command = [
                (string) ($harness['python'] ?? 'python'),
                '-m', 'harness.cli', 'execute-action',
                '--action-file', $actionFile,
                '--approval-file', $approvalFile,
                '--scope', $scopePath,
                '--public-key', (string) ($harness['public_key'] ?? ''),
                '--state-dir', $stateDir,
                $dryRun ? '--dry-run' : '--no-dry-run',
            ];

            $allowlistIps = $this->extractOwnerAllowlistIps($alert);
            if ($allowlistIps !== []) {
                array_push($command, '--owner-allowlist', implode(',', $allowlistIps));
            }

            $evidenceIps = $this->extractEvidenceIps($alert);
            if ($evidenceIps !== []) {
                array_push($command, '--evidence-ips', implode(',', $evidenceIps));
            }

            $command[] = '--json';

            $env = [
                'PYTHONPATH' => $harnessRoot.DIRECTORY_SEPARATOR.'src',
                'PYTHONIOENCODING' => 'utf-8',
                'COLUMNS' => '400',
            ];
            if ($hmacSecret !== '') {
                $env['HARNESS_APPROVAL_HMAC_SECRET'] = $hmacSecret;
            }

            $result = Process::path($harnessRoot)
                ->env($env)
                ->timeout((int) ($harness['timeout'] ?? 120))
                ->run($command);

            $parsed = $this->parseJsonObject($result->output());
            if (is_array($parsed) && isset($parsed['receipt_id'], $parsed['status'])) {
                return $parsed;
            }

            $err = trim($result->errorOutput()) ?: trim($result->output()) ?: 'Harness execute-action failed.';

            return $this->makeLocalReceipt(
                actionId: (string) ($action['action_id'] ?? 'unknown'),
                alertId: $alert->alert_id,
                actionType: (string) ($action['action_type'] ?? 'unknown'),
                templateId: (string) ($action['parameters']['template_id'] ?? 'unknown'),
                tier: 2,
                targetAlias: (string) ($action['target_alias'] ?? $alert->host_alias),
                status: 'failed',
                reasons: ['harness_process_failed'],
                summary: Str::limit(preg_replace('/\s+/', ' ', $err) ?: 'Harness execute-action failed.', 500),
                approvalId: (string) ($approvalRecord['approval_id'] ?? ''),
                dryRun: $dryRun,
            );
        } finally {
            @unlink($actionFile);
            @unlink($approvalFile);
        }
    }

    /**
     * @param  array<string, mixed>  $receipt
     * @return array<string, mixed>
     */
    private function invokeHarnessRollback(
        SecurityAlert $alert,
        array $receipt,
        bool $dryRun,
    ): array {
        $harness = config('agent.harness');
        $harnessRoot = (string) ($harness['root'] ?? base_path('../harness'));
        $workDir = storage_path('app/harness-actions');
        if (! is_dir($workDir)) {
            mkdir($workDir, 0775, true);
        }

        $scopePath = $this->resolveScopePath($alert);
        if ($scopePath === null) {
            return $this->makeLocalRollbackReceipt(
                receiptId: (string) ($receipt['receipt_id'] ?? 'unknown'),
                actionId: (string) ($receipt['action_id'] ?? 'unknown'),
                targetAlias: (string) ($receipt['target_alias'] ?? $alert->host_alias),
                rollbackAction: (string) ($receipt['rollback_action'] ?? 'none'),
                status: 'denied',
                reasons: ['user_scope_missing'],
                summary: 'Refusing rollback: no minted per-user signed scope exists for this alert owner (OWN-03/OWN-04).',
                dryRun: $dryRun,
            );
        }

        $stateDir = (string) ($harness['actions_state_dir'] ?? storage_path('app/harness-actions-state'));
        if (! is_dir($stateDir)) {
            mkdir($stateDir, 0775, true);
        }

        if (! is_dir($workDir)) {
            mkdir($workDir, 0775, true);
        }

        $receiptFile = $workDir.DIRECTORY_SEPARATOR.'receipt-'.Str::lower(Str::random(8)).'.json';

        try {
            file_put_contents($receiptFile, json_encode($receipt, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT));
            $command = [
                (string) ($harness['python'] ?? 'python'),
                '-m', 'harness.cli', 'rollback-action',
                '--receipt-file', $receiptFile,
                '--scope', $scopePath,
                '--public-key', (string) ($harness['public_key'] ?? ''),
                '--state-dir', $stateDir,
                $dryRun ? '--dry-run' : '--no-dry-run',
                '--json',
            ];

            $result = Process::path($harnessRoot)
                ->env([
                    'PYTHONPATH' => $harnessRoot.DIRECTORY_SEPARATOR.'src',
                    'PYTHONIOENCODING' => 'utf-8',
                    'COLUMNS' => '400',
                ])
                ->timeout((int) ($harness['timeout'] ?? 120))
                ->run($command);

            $parsed = $this->parseJsonObject($result->output());
            if (is_array($parsed) && isset($parsed['rollback_id'], $parsed['status'])) {
                return $parsed;
            }

            $err = trim($result->errorOutput()) ?: trim($result->output()) ?: 'Harness rollback-action failed.';

            return $this->makeLocalRollbackReceipt(
                receiptId: (string) ($receipt['receipt_id'] ?? 'unknown'),
                actionId: (string) ($receipt['action_id'] ?? 'unknown'),
                targetAlias: (string) ($receipt['target_alias'] ?? $alert->host_alias),
                rollbackAction: (string) ($receipt['rollback_action'] ?? 'none'),
                status: 'failed',
                reasons: ['harness_rollback_failed'],
                summary: Str::limit(preg_replace('/\s+/', ' ', $err) ?: 'Harness rollback-action failed.', 500),
                dryRun: $dryRun,
            );
        } finally {
            @unlink($receiptFile);
        }
    }

    /**
     * @param  list<string>  $reasons
     * @return array<string, mixed>
     */
    private function recordLocalRefusal(
        SecurityAlert $alert,
        string $actionId,
        string $actionType,
        string $templateId,
        int $tier,
        string $targetAlias,
        string $status,
        array $reasons,
        string $summary,
        string $approvalId,
        bool $dryRun,
        ?int $actionIndex = null,
    ): array {
        $receipt = $this->makeLocalReceipt(
            actionId: $actionId,
            alertId: $alert->alert_id,
            actionType: $actionType,
            templateId: $templateId,
            tier: $tier,
            targetAlias: $targetAlias,
            status: $status,
            reasons: $reasons,
            summary: $summary,
            approvalId: $approvalId,
            dryRun: $dryRun,
        );

        if ($actionIndex !== null) {
            $this->persistExecutionReceipt($alert, $actionIndex, $receipt);
        } else {
            $this->appendReceipt($alert, $receipt);
        }

        return $receipt;
    }

    /**
     * @param  array<string, mixed>  $receipt
     */
    private function persistExecutionReceipt(SecurityAlert $alert, int $actionIndex, array $receipt): void
    {
        DB::transaction(function () use ($alert, $actionIndex, $receipt): void {
            $locked = SecurityAlert::whereKey($alert->id)->lockForUpdate()->first();
            if ($locked === null) {
                return;
            }

            $payload = is_array($locked->result_payload) ? $locked->result_payload : [];
            $receipts = is_array($locked->action_receipts) ? $locked->action_receipts : [];
            $receipts[] = $receipt;

            if (isset($payload['escalation']['proposed_actions'][$actionIndex])) {
                $action = &$payload['escalation']['proposed_actions'][$actionIndex];
                $status = (string) ($receipt['status'] ?? 'failed');

                if ($status === 'executed') {
                    $action['approval_status'] = 'approved';
                    $action['execution_result'] = [
                        'status' => 'executed',
                        'executed_at' => $receipt['executed_at'] ?? now()->utc()->toIso8601String(),
                        'output_summary' => Str::limit((string) ($receipt['output_summary'] ?? 'Executed.'), 600),
                        'artifact_sha256' => $receipt['receipt_sha256'] ?? null,
                    ];
                } elseif ($status === 'denied' && (($action['risk_level'] ?? '') !== 'HIGH')) {
                    $action['approval_status'] = 'denied_by_policy';
                    $action['execution_result'] = [
                        'status' => 'not_executed',
                        'executed_at' => null,
                        'output_summary' => Str::limit((string) ($receipt['output_summary'] ?? 'Denied by policy.'), 600),
                        'artifact_sha256' => null,
                    ];
                } else {
                    // Keep HIGH/Tier 3 actions at advisory/not_executed and expired Tier 2 actions at not_executed.
                    $action['execution_result']['status'] = 'not_executed';
                    $action['execution_result']['executed_at'] = null;
                    $action['execution_result']['output_summary'] = Str::limit(
                        (string) ($receipt['output_summary'] ?? $action['execution_result']['output_summary'] ?? ''),
                        600,
                    );
                }
                unset($action);

                $actions = $payload['escalation']['proposed_actions'];
                $hasPending = false;
                $hasAdvisory = false;
                foreach ($actions as $item) {
                    if (($item['approval_status'] ?? null) === 'pending') {
                        $hasPending = true;
                    }
                    if (($item['approval_status'] ?? null) === 'advisory') {
                        $hasAdvisory = true;
                    }
                }

                if (! $hasPending && ($payload['pipeline_status'] ?? null) === 'awaiting_approval') {
                    $payload['pipeline_status'] = 'handled';
                    $payload['escalation']['governance_mode'] = $hasAdvisory ? 'advisory' : 'auto_executed';
                }
            }

            $locked->update([
                'pipeline_status' => $payload['pipeline_status'] ?? $locked->pipeline_status,
                'result_payload' => $payload,
                'action_receipts' => $receipts,
            ]);

            $this->recordAuditEvent($locked, $receipt);
        });

        $alert->refresh();
    }

    /**
     * Compute canonical HMAC-SHA256 matching Python `compute_approval_hmac()` (#49 H-01).
     *
     * @param  array<string, mixed>  $record
     */
    public static function computeApprovalHmac(array $record, string $secret): string
    {
        unset($record['approval_hmac']);
        foreach (['decided_at', 'expires_at'] as $tsKey) {
            if (isset($record[$tsKey]) && is_string($record[$tsKey])) {
                try {
                    $record[$tsKey] = CarbonImmutable::parse($record[$tsKey])->utc()->format('Y-m-d\TH:i:s\Z');
                } catch (\Throwable) {
                    // Leave invalid timestamps untouched so Python rejects them fail-closed.
                }
            }
        }
        ksort($record, SORT_STRING);
        $canonical = (string) json_encode($record, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        return 'hmac-sha256:'.hash_hmac('sha256', $canonical, $secret);
    }

    /**
     * Resolve the alert owner's per-user minted Ed25519 scope (OWN-04), failing closed when
     * `allow_shared_lab_scope_fallback` is disabled and no user scope exists.
     */
    private function resolveScopePath(SecurityAlert $alert): ?string
    {
        $harness = config('agent.harness');
        if ($alert->user_id !== null) {
            $dir = (string) ($harness['user_scopes_dir'] ?? storage_path('app/harness-scopes'));
            $userScope = rtrim($dir, DIRECTORY_SEPARATOR).DIRECTORY_SEPARATOR."user-{$alert->user_id}.signed.json";
            if (is_file($userScope)) {
                return $userScope;
            }
            if (! (bool) ($harness['allow_shared_lab_scope_fallback'] ?? false)) {
                return null;
            }
        }

        return (string) ($harness['scope'] ?? '');
    }

    /**
     * @param  array<string, mixed>  $entry
     */
    private function appendReceipt(SecurityAlert $alert, array $entry): void
    {
        DB::transaction(function () use ($alert, $entry): void {
            $locked = SecurityAlert::whereKey($alert->id)->lockForUpdate()->first();
            if ($locked === null) {
                return;
            }
            $receipts = is_array($locked->action_receipts) ? $locked->action_receipts : [];
            $receipts[] = $entry;
            $locked->update(['action_receipts' => $receipts]);
            $this->recordAuditEvent($locked, $entry);
        });

        $alert->refresh();
    }

    /**
     * @param  array<string, mixed>  $entry
     */
    private function recordAuditEvent(SecurityAlert $alert, array $entry): void
    {
        $status = (string) ($entry['status'] ?? 'unknown');
        $eventType = isset($entry['rollback_id'])
            ? 'action.rollback.'.$status
            : 'action.execution.'.$status;

        AuditLog::create([
            'user_id' => $alert->user_id,
            'event_type' => $eventType,
            'actor_type' => 'system',
            'subject_type' => SecurityAlert::class,
            'subject_id' => $alert->alert_id,
            'context' => [
                'action_id' => $entry['action_id'] ?? null,
                'receipt_id' => $entry['receipt_id'] ?? null,
                'rollback_id' => $entry['rollback_id'] ?? null,
                'policy_verdict' => $entry['policy_verdict'] ?? null,
                'policy_reasons' => $entry['policy_reasons'] ?? [],
                'status' => $status,
                'dry_run' => $entry['dry_run'] ?? true,
            ],
        ]);
    }

    /**
     * @return array<string, mixed>
     */
    private function approvalModelToPayload(ActionApproval $approval, bool $passwordConfirmed = false): array
    {
        $hash = (string) $approval->args_hash;

        return [
            'approval_id' => (string) $approval->id,
            'action_id' => (string) $approval->action_id,
            'alert_id' => (string) $approval->alert_id,
            'approved_by' => 'user:'.$approval->user_id,
            'decision' => (string) $approval->decision,
            'args_sha256' => str_starts_with($hash, 'sha256:') ? $hash : 'sha256:'.$hash,
            'decided_at' => ($approval->decided_at ?? now())->utc()->format('Y-m-d\TH:i:s\Z'),
            'expires_at' => $approval->expires_at->utc()->format('Y-m-d\TH:i:s\Z'),
            'password_confirmed' => $passwordConfirmed,
        ];
    }

    /**
     * @param  array<string, mixed>  $record
     * @return array<string, mixed>
     */
    private function normalizeApprovalPayload(array $record, ?bool $passwordConfirmed = null): array
    {
        if (! isset($record['args_sha256']) && isset($record['args_hash'])) {
            $hash = (string) $record['args_hash'];
            $record['args_sha256'] = str_starts_with($hash, 'sha256:') ? $hash : 'sha256:'.$hash;
        }
        if ($passwordConfirmed !== null) {
            $record['password_confirmed'] = $passwordConfirmed;
        } elseif (! array_key_exists('password_confirmed', $record)) {
            $record['password_confirmed'] = false;
        }

        return $record;
    }

    /**
     * @param  array<string, mixed>  $receipt
     * @return array<string, mixed>
     */
    private function finalizeWithApprovalModel(?ActionApproval $approval, array $receipt): array
    {
        if ($approval !== null) {
            $approval->update(['execution_result' => $receipt]);
        }

        return $receipt;
    }

    /**
     * @param  list<array<string, mixed>>  $actions
     */
    private function findActionIndex(array $actions, string $actionId): ?int
    {
        foreach ($actions as $idx => $action) {
            if (($action['action_id'] ?? null) === $actionId) {
                return (int) $idx;
            }
        }

        return null;
    }

    private function parseTimestamp(mixed $value): ?CarbonImmutable
    {
        if (! is_string($value) || trim($value) === '') {
            return null;
        }
        try {
            return CarbonImmutable::parse($value)->utc();
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * @return array<string, mixed>|null
     */
    private function parseJsonObject(string $output): ?array
    {
        $start = strpos($output, '{');
        $end = strrpos($output, '}');
        if ($start === false || $end === false) {
            return null;
        }
        $decoded = json_decode(substr($output, $start, $end - $start + 1), true);

        return is_array($decoded) ? $decoded : null;
    }

    /**
     * @param  list<string>  $reasons
     * @return array<string, mixed>
     */
    private function makeLocalReceipt(
        string $actionId,
        string $alertId,
        string $actionType,
        string $templateId,
        int $tier,
        string $targetAlias,
        string $status,
        array $reasons,
        string $summary,
        string $approvalId,
        bool $dryRun,
    ): array {
        $body = [
            'schema_version' => '1.0',
            'receipt_id' => 'rcpt-'.Str::lower(Str::random(10)),
            'action_id' => $actionId,
            'alert_id' => $alertId,
            'action_type' => $actionType,
            'template_id' => $templateId,
            'tier' => $tier,
            'target_alias' => $targetAlias,
            'status' => $status,
            'policy_verdict' => 'deny',
            'policy_reasons' => $reasons,
            'executed_at' => null,
            'ttl_seconds' => null,
            'rollback_due_at' => null,
            'rollback_action' => null,
            'rollback_params' => [],
            'args_sha256' => null,
            'approval_id' => $approvalId ?: null,
            'dry_run' => $dryRun,
            'adapter' => 'laravel_policy_guard',
            'command_preview' => [],
            'output_summary' => Str::limit($summary, 600),
        ];
        $body['receipt_sha256'] = 'sha256:'.hash('sha256', (string) json_encode($body, JSON_UNESCAPED_SLASHES));

        return $body;
    }

    /**
     * @param  list<string>  $reasons
     * @return array<string, mixed>
     */
    private function makeLocalRollbackReceipt(
        string $receiptId,
        string $actionId,
        string $targetAlias,
        string $rollbackAction,
        string $status,
        array $reasons,
        string $summary,
        bool $dryRun,
    ): array {
        $body = [
            'schema_version' => '1.0',
            'rollback_id' => 'rbk-'.Str::lower(Str::random(10)),
            'receipt_id' => $receiptId,
            'action_id' => $actionId,
            'target_alias' => $targetAlias,
            'rollback_action' => $rollbackAction,
            'rollback_params' => [],
            'status' => $status,
            'policy_verdict' => 'deny',
            'policy_reasons' => $reasons,
            'rolled_back_at' => null,
            'dry_run' => $dryRun,
            'adapter' => 'laravel_policy_guard',
            'command_preview' => [],
            'output_summary' => Str::limit($summary, 600),
        ];
        $body['receipt_sha256'] = 'sha256:'.hash('sha256', (string) json_encode($body, JSON_UNESCAPED_SLASHES));

        return $body;
    }

    /**
     * Collect Owner allowlisted IPs from the alert's bound server metadata (if configured).
     *
     * @return list<string>
     */
    private function extractOwnerAllowlistIps(SecurityAlert $alert): array
    {
        $raw = $alert->server?->metadata['allowlist_ips'] ?? null;

        return $this->normalizeIpList($raw);
    }

    /**
     * Collect verified current-run evidence IPs from the alert's Layer 2 investigation context.
     *
     * @return list<string>
     */
    private function extractEvidenceIps(SecurityAlert $alert): array
    {
        $investigation = $alert->result_payload['investigation'] ?? null;
        if (! is_array($investigation)) {
            return [];
        }

        $ips = $this->normalizeIpList($investigation['evidence_ips'] ?? null);

        $findings = $investigation['findings'] ?? null;
        if (is_array($findings)) {
            $texts = [];
            foreach ($findings as $finding) {
                if (! is_array($finding)) {
                    continue;
                }
                foreach (($finding['claims'] ?? []) as $claim) {
                    if (is_array($claim) && is_string($claim['statement'] ?? null)) {
                        $texts[] = $claim['statement'];
                    }
                }
                foreach (($finding['evidence_refs'] ?? []) as $ref) {
                    if (is_array($ref) && is_string($ref['excerpt'] ?? null)) {
                        $texts[] = $ref['excerpt'];
                    }
                }
            }
            foreach ($texts as $text) {
                if (preg_match_all('/\b(?:\d{1,3}\.){3}\d{1,3}\b/', $text, $matches)) {
                    foreach ($matches[0] as $candidate) {
                        if (filter_var($candidate, FILTER_VALIDATE_IP) !== false && ! in_array($candidate, $ips, true)) {
                            $ips[] = $candidate;
                        }
                    }
                }
            }
        }

        return $ips;
    }

    /**
     * @return list<string>
     */
    private function normalizeIpList(mixed $raw): array
    {
        $items = [];
        if (is_string($raw)) {
            $items = explode(',', $raw);
        } elseif (is_array($raw)) {
            $items = $raw;
        }

        $out = [];
        foreach ($items as $item) {
            if (! is_string($item)) {
                continue;
            }
            $trimmed = trim($item);
            if ($trimmed !== '' && filter_var($trimmed, FILTER_VALIDATE_IP) !== false && ! in_array($trimmed, $out, true)) {
                $out[] = $trimmed;
            }
        }

        return $out;
    }
}
