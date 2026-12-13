<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use App\Jobs\ExecuteApprovedActionJob;
use App\Models\ActionApproval;
use App\Models\SecurityAlert;
use App\Security\ActionApprovalService;
use App\Support\Audit;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\RateLimiter;
use InvalidArgumentException;

/**
 * Owner approval/decline endpoint for Layer 3 proposed actions (Issue #14, #42, APR-01..05, AUTHZ-02/04).
 */
class ActionApprovalController extends Controller
{
    /**
     * POST /api/v1/alerts/{alert_id}/actions/{action_id}/resolve
     */
    public function resolve(
        Request $request,
        string $alertId,
        string $actionId,
        ActionApprovalService $approvals,
    ): JsonResponse {
        $user = $request->user();

        // T-02 / APR-01 / AUTHZ-04: verify alert ownership first so cross-account requests always return 404.
        $alertExists = SecurityAlert::whereBelongsTo($user)
            ->where('alert_id', $alertId)
            ->when($request->filled('server_id'), fn ($q) => $q->where('server_id', $request->integer('server_id')))
            ->exists();
        if (! $alertExists) {
            abort(404);
        }

        $validated = $request->validate([
            'decision' => ['required', 'string', 'in:approve,decline'],
            'current_password' => ['nullable', 'string'],
            'args_hash' => ['required_if:decision,approve', 'nullable', 'string', 'size:64'],
            'parameters' => ['nullable', 'array'],
            'server_id' => ['nullable', 'integer'],
        ]);

        // AUTHN-07 / APR-01 / #42 / #57: require explicit current_password on every resolve,
        // with a dedicated per-user brute-force throttle on failed password attempts.
        $passwordThrottleKey = 'action-resolve-password:'.$user->id;
        if (RateLimiter::tooManyAttempts($passwordThrottleKey, 5)) {
            $retryAfter = RateLimiter::availableIn($passwordThrottleKey);

            return response()->json([
                'error' => 'password_attempts_exceeded',
                'message' => 'Too many failed password confirmation attempts. Please wait before retrying.',
                'retry_after' => $retryAfter,
            ], 429)->header('Retry-After', (string) $retryAfter);
        }

        $currentPassword = $validated['current_password'] ?? null;
        $passwordConfirmed = $currentPassword !== null
            && $currentPassword !== ''
            && Hash::check($currentPassword, $user->password);

        if (! $passwordConfirmed) {
            RateLimiter::hit($passwordThrottleKey, 60);

            return response()->json([
                'error' => 'password_confirmation_required',
                'message' => 'Fresh Owner password confirmation (`current_password`) is required to resolve actions (AUTHN-07).',
            ], 422);
        }

        RateLimiter::clear($passwordThrottleKey);

        $dispatchJob = null;

        $response = DB::transaction(function () use (
            $request,
            $user,
            $alertId,
            $actionId,
            $validated,
            $approvals,
            $passwordConfirmed,
            &$dispatchJob,
        ): JsonResponse {
            // Lock alert row to serialize concurrent resolves and prevent lost updates on result_payload.
            $alert = SecurityAlert::whereBelongsTo($user)
                ->where('alert_id', $alertId)
                ->when($request->filled('server_id'), fn ($q) => $q->where('server_id', $request->integer('server_id')))
                ->with('server')
                ->latest('id')
                ->lockForUpdate()
                ->firstOrFail();

            if (! Gate::forUser($user)->allows('resolve', $alert)) {
                abort(404);
            }

            $resultPayload = $alert->result_payload;
            $proposedActions = $resultPayload['escalation']['proposed_actions'] ?? null;
            if (! is_array($proposedActions)) {
                abort(404);
            }

            $actionIndex = null;
            $action = null;
            foreach ($proposedActions as $idx => $candidate) {
                if (is_array($candidate) && ($candidate['action_id'] ?? null) === $actionId) {
                    $actionIndex = $idx;
                    $action = $candidate;
                    break;
                }
            }

            if ($action === null || $actionIndex === null) {
                abort(404);
            }

            // GOV-01 / T-09: Tier 3 HIGH-risk / advisory / denied actions have no execution path.
            if (
                ($action['risk_level'] ?? null) === 'HIGH'
                || ($action['policy_verdict'] ?? null) === 'deny'
                || ($action['approval_status'] ?? null) === 'advisory'
            ) {
                Audit::record('approval.denied_tier3', $user->id, 'user', $alert, [
                    'alert_id' => $alert->alert_id,
                    'action_id' => $actionId,
                    'action_type' => $action['action_type'] ?? null,
                ]);

                return response()->json([
                    'error' => 'tier3_no_execution_path',
                    'message' => 'Tier 3 / advisory actions have no system execution path (GOV-01).',
                ], 422);
            }

            if (($action['approval_status'] ?? null) !== 'pending') {
                return response()->json([
                    'error' => 'action_not_pending',
                    'message' => 'This action is no longer pending approval.',
                ], 409);
            }

            $actionType = (string) ($action['action_type'] ?? '');
            $targetAlias = (string) ($action['target_alias'] ?? $alert->host_alias);
            $storedParams = is_array($action['parameters'] ?? null) ? $action['parameters'] : [];
            $canonicalHash = ActionApproval::computeArgsHash($actionType, $targetAlias, $storedParams);

            // Lock existing ActionApproval row scoped strictly to this security_alert_id under transaction.
            $approval = ActionApproval::where('user_id', $user->id)
                ->where('security_alert_id', $alert->id)
                ->where('alert_id', $alert->alert_id)
                ->where('action_id', $actionId)
                ->latest('created_at')
                ->lockForUpdate()
                ->first();

            if ($approval === null) {
                try {
                    $approval = $approvals->createOrMergePending($alert, $action);
                } catch (InvalidArgumentException $e) {
                    return response()->json(['error' => 'invalid_action_parameters', 'message' => $e->getMessage()], 422);
                }
            }

            if (! Gate::forUser($user)->allows('decide', $approval)) {
                abort(404);
            }

            // APR-03 / T-08: reject expired approvals (> 15 minutes).
            if ($approval->decision === 'expired' || $approval->expires_at->isPast()) {
                if ($approval->decision === 'pending') {
                    $approval->forceFill(['decision' => 'expired', 'decided_at' => now()])->save();
                }
                Audit::record('approval.expired', $user->id, 'user', $approval, [
                    'alert_id' => $alert->alert_id,
                    'action_id' => $actionId,
                ]);

                return response()->json([
                    'error' => 'approval_expired',
                    'message' => 'Approval request has expired after 15 minutes (APR-03).',
                ], 422);
            }

            // Re-check pending state on the locked approval row to prevent concurrent double execution.
            if ($approval->decision !== 'pending') {
                return response()->json([
                    'error' => 'action_not_pending',
                    'message' => 'This approval has already been resolved.',
                ], 409);
            }

            // APR-02 / T-08: SHA-256 argument binding check against stored action and any submitted hash/parameters.
            $submittedHash = $validated['args_hash'] ?? null;
            $submittedParamsHash = isset($validated['parameters'])
                ? ActionApproval::computeArgsHash($actionType, $targetAlias, $validated['parameters'])
                : null;

            if (
                ! hash_equals($approval->args_hash, $canonicalHash)
                || ($submittedHash !== null && ! hash_equals($approval->args_hash, $submittedHash))
                || ($submittedParamsHash !== null && ! hash_equals($approval->args_hash, $submittedParamsHash))
            ) {
                Audit::record('approval.rejected_args_mismatch', $user->id, 'user', $approval, [
                    'alert_id' => $alert->alert_id,
                    'action_id' => $actionId,
                ]);

                return response()->json([
                    'error' => 'args_hash_mismatch',
                    'message' => 'Action arguments changed after the approval request was issued (APR-02).',
                ], 422);
            }

            $decision = $validated['decision'];

            if ($decision === 'approve') {
                // APR-05: reject approve if this run/tool already reached the 3-rejection stop ceiling.
                if ($approvals->rejectionCountForAction($alert, $actionType) >= ActionApprovalService::MAX_REJECTIONS_PER_TOOL) {
                    return response()->json([
                        'error' => 'run_stopped_max_rejections',
                        'message' => 'This run has stopped after reaching the maximum rejections for this action type (APR-05).',
                    ], 422);
                }

                // GOV-04: Owner allowlist and TTL bounds check.
                if ($approvals->isProtectedAllowlistTarget($alert, $actionType, $storedParams)) {
                    Audit::record('approval.denied_allowlist', $user->id, 'user', $approval, [
                        'alert_id' => $alert->alert_id,
                        'action_id' => $actionId,
                    ]);

                    return response()->json([
                        'error' => 'protected_allowlist_target',
                        'message' => 'Cannot block loopback or Owner-allowlisted IP addresses (GOV-04).',
                    ], 422);
                }

                try {
                    $approvals->resolveRollbackTtlSeconds($actionType, $storedParams);
                } catch (InvalidArgumentException $e) {
                    return response()->json(['error' => 'invalid_ttl', 'message' => $e->getMessage()], 422);
                }

                $now = now();
                $approval->forceFill([
                    'decision' => 'approved',
                    'decided_at' => $now,
                    'password_confirmed_at' => $now,
                ])->save();

                $proposedActions[$actionIndex]['approval_status'] = 'approved';
            } else {
                $approval->forceFill([
                    'decision' => 'declined',
                    'decided_at' => now(),
                ])->save();

                $proposedActions[$actionIndex]['approval_status'] = 'declined';
            }

            $rejectionCount = $decision === 'decline'
                ? $approvals->rejectionCountForAction($alert, $actionType)
                : 0;
            $runStopped = $decision === 'decline' && $rejectionCount >= ActionApprovalService::MAX_REJECTIONS_PER_TOOL;

            // APR-05: when the run stops after 3 declines, cancel all remaining pending actions on this alert.
            if ($runStopped) {
                foreach ($proposedActions as $idx => $candidate) {
                    if (is_array($candidate) && ($candidate['approval_status'] ?? null) === 'pending') {
                        $proposedActions[$idx]['approval_status'] = 'declined';
                    }
                }
                ActionApproval::where('user_id', $user->id)
                    ->where('security_alert_id', $alert->id)
                    ->where('decision', 'pending')
                    ->update(['decision' => 'declined', 'decided_at' => now()]);
            }

            $resultPayload['escalation']['proposed_actions'] = $proposedActions;

            $hasRemainingPending = collect($proposedActions)->contains(
                fn ($a) => is_array($a) && ($a['approval_status'] ?? null) === 'pending'
            );

            if ($runStopped || ! $hasRemainingPending) {
                $alert->pipeline_status = 'handled';
                $resultPayload['pipeline_status'] = 'handled';
            }

            $alert->result_payload = $resultPayload;
            $alert->save();

            $executionDispatched = false;
            if ($decision === 'approve') {
                $dispatchJob = [
                    'securityAlertId' => $alert->id,
                    'actionId' => $actionId,
                    'approvalRecord' => [
                        'approval_id' => (string) $approval->id,
                        'action_id' => $actionId,
                        'alert_id' => $alert->alert_id,
                        'approved_by' => 'user:'.$user->id,
                        'decision' => 'approved',
                        'args_sha256' => 'sha256:'.$approval->args_hash,
                        'decided_at' => ($approval->decided_at ?? now())->utc()->format('Y-m-d\TH:i:s\Z'),
                        'expires_at' => $approval->expires_at->utc()->format('Y-m-d\TH:i:s\Z'),
                        'password_confirmed' => $passwordConfirmed,
                    ],
                    'dryRun' => (bool) config('agent.escalation.dry_run', true),
                ];
                $executionDispatched = true;
            }

            Audit::record('approval.decided', $user->id, 'user', $approval, [
                'alert_id' => $alert->alert_id,
                'action_id' => $actionId,
                'action_type' => $actionType,
                'decision' => $approval->decision,
                'args_hash' => $approval->args_hash,
                'execution_dispatched' => $executionDispatched,
                'run_stopped' => $runStopped,
            ]);

            return response()->json([
                'approval_id' => $approval->id,
                'alert_id' => $alert->alert_id,
                'action_id' => $actionId,
                'decision' => $approval->decision,
                'args_hash' => $approval->args_hash,
                'pipeline_status' => $alert->pipeline_status,
                'execution_dispatched' => $executionDispatched,
                'run_stopped' => $runStopped,
                'stop_reason' => $runStopped ? 'max_tool_rejections_reached' : null,
            ]);
        });

        if ($dispatchJob !== null) {
            ExecuteApprovedActionJob::dispatch(
                securityAlertId: $dispatchJob['securityAlertId'],
                actionId: $dispatchJob['actionId'],
                approvalRecord: $dispatchJob['approvalRecord'],
                dryRun: $dispatchJob['dryRun'],
            );
        }

        return $response;
    }
}
