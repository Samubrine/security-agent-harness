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
use Illuminate\Support\Facades\Hash;
use InvalidArgumentException;

/**
 * Owner approval/decline endpoint for Layer 3 proposed actions (Issue #14, APR-01..05, AUTHZ-02/04).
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

        // T-02 / APR-01 / AUTHZ-04: another user's alert returns 404 without creating any approval record.
        $alert = SecurityAlert::whereBelongsTo($user)
            ->where('alert_id', $alertId)
            ->with('server')
            ->firstOrFail();

        $validated = $request->validate([
            'decision' => ['required', 'string', 'in:approve,decline'],
            'current_password' => ['nullable', 'string'],
            'args_hash' => ['required_if:decision,approve', 'nullable', 'string', 'size:64'],
            'parameters' => ['nullable', 'array'],
        ]);

        // AUTHN-07 / APR-01: require password re-confirmation (explicit current_password or recent confirmation session).
        $passwordConfirmed = $this->isPasswordConfirmed($request, $validated['current_password'] ?? null);
        if (! $passwordConfirmed) {
            return response()->json([
                'error' => 'password_confirmation_required',
                'message' => 'Owner password re-confirmation is required to resolve actions (AUTHN-07).',
            ], 422);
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

        // Find existing ActionApproval record for this alert/action, or materialize/merge one (APR-04).
        $approval = ActionApproval::where('user_id', $user->id)
            ->where('alert_id', $alert->alert_id)
            ->where('action_id', $actionId)
            ->latest('created_at')
            ->first();

        if ($approval === null) {
            try {
                $approval = $approvals->createOrMergePending($alert, $action);
            } catch (InvalidArgumentException $e) {
                return response()->json(['error' => 'invalid_action_parameters', 'message' => $e->getMessage()], 422);
            }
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

            $approval->forceFill([
                'decision' => 'approved',
                'decided_at' => now(),
                'password_confirmed_at' => $passwordConfirmed ? now() : null,
            ])->save();

            $proposedActions[$actionIndex]['approval_status'] = 'approved';
        } else {
            $approval->forceFill([
                'decision' => 'declined',
                'decided_at' => now(),
            ])->save();

            $proposedActions[$actionIndex]['approval_status'] = 'declined';
        }

        $resultPayload['escalation']['proposed_actions'] = $proposedActions;

        $rejectionCount = $decision === 'decline'
            ? $approvals->rejectionCountForAction($alert, $actionType)
            : 0;
        $runStopped = $decision === 'decline' && $rejectionCount >= ActionApprovalService::MAX_REJECTIONS_PER_TOOL;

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
            ExecuteApprovedActionJob::dispatch(
                securityAlertId: $alert->id,
                actionId: $actionId,
                approvalRecord: [
                    'approval_id' => (string) $approval->id,
                    'action_id' => (string) $approval->action_id,
                    'alert_id' => (string) $approval->alert_id,
                    'approved_by' => 'user:'.$user->id,
                    'decision' => 'approved',
                    'args_sha256' => 'sha256:'.$approval->args_hash,
                    'decided_at' => ($approval->decided_at ?? now())->utc()->toIso8601String(),
                    'expires_at' => $approval->expires_at->utc()->toIso8601String(),
                    'password_confirmed' => $passwordConfirmed,
                ],
                dryRun: (bool) config('agent.escalation.dry_run', true),
            );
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
    }

    private function isPasswordConfirmed(Request $request, ?string $currentPassword): bool
    {
        $user = $request->user();
        if ($user === null) {
            return false;
        }
        if ($currentPassword !== null && $currentPassword !== '' && Hash::check($currentPassword, $user->password)) {
            $request->session()->put('auth.password_confirmed_at', time());

            return true;
        }

        $confirmedAt = $request->session()->get('auth.password_confirmed_at');
        $timeout = (int) config('auth.password_timeout', 900);

        return is_int($confirmedAt) && (time() - $confirmedAt) < $timeout;
    }
}
