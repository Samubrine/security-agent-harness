<?php

namespace App\Security;

use App\Models\ActionApproval;
use App\Models\SecurityAlert;
use App\Support\Audit;
use InvalidArgumentException;

/**
 * Cryptographically bound Owner approval lifecycle for Layer 3 actions (APR-01..05, GOV-01, GOV-04).
 */
final class ActionApprovalService
{
    public const EXPIRY_MINUTES = 15;

    public const MAX_REJECTIONS_PER_TOOL = 3;

    public const DEFAULT_BLOCK_TTL_SECONDS = 3600;

    public const MAX_BLOCK_TTL_SECONDS = 86_400;

    /**
     * Create or deduplicate (APR-04) an active pending approval record for a proposed Layer 3 action.
     *
     * @param  array<string, mixed>  $proposedAction
     */
    public function createOrMergePending(SecurityAlert $alert, array $proposedAction, ?string $promptShown = null): ActionApproval
    {
        $actionId = (string) ($proposedAction['action_id'] ?? '');
        $actionType = (string) ($proposedAction['action_type'] ?? '');
        $targetAlias = (string) ($proposedAction['target_alias'] ?? $alert->host_alias);
        $parameters = is_array($proposedAction['parameters'] ?? null) ? $proposedAction['parameters'] : [];

        $argsHash = ActionApproval::computeArgsHash($actionType, $targetAlias, $parameters);

        // APR-04: at most one active approval request per action on this alert/server.
        $existing = ActionApproval::where('user_id', $alert->user_id)
            ->where('security_alert_id', $alert->id)
            ->where('action_id', $actionId)
            ->where('action_type', $actionType)
            ->where('target_alias', $targetAlias)
            ->where('args_hash', $argsHash)
            ->where('decision', 'pending')
            ->where('expires_at', '>', now())
            ->when(
                $alert->server_id !== null,
                fn ($q) => $q->where('server_id', $alert->server_id),
                fn ($q) => $q->whereNull('server_id'),
            )
            ->first();

        if ($existing !== null) {
            return $existing;
        }

        $rollbackTtl = $this->resolveRollbackTtlSeconds($actionType, $parameters);
        $prompt = $promptShown ?? $this->buildSpotlightedPrompt($proposedAction, $parameters);

        $approval = ActionApproval::create([
            'user_id' => $alert->user_id,
            'security_alert_id' => $alert->id,
            'server_id' => $alert->server_id,
            'alert_id' => $alert->alert_id,
            'run_id' => $alert->run_id,
            'action_id' => $actionId,
            'action_type' => $actionType,
            'target_alias' => $targetAlias,
            'parameters' => $parameters,
            'args_hash' => $argsHash,
            'prompt_shown' => $prompt,
            'rollback_ttl_seconds' => $rollbackTtl,
            'decision' => 'pending',
            'expires_at' => now()->addMinutes(self::EXPIRY_MINUTES),
        ]);

        Audit::record('approval.requested', $alert->user_id, 'system', $approval, [
            'alert_id' => $alert->alert_id,
            'action_id' => $actionId,
            'action_type' => $actionType,
            'target_alias' => $targetAlias,
            'args_hash' => $argsHash,
        ]);

        return $approval;
    }

    /**
     * Materialize/merge pending ActionApproval records for all pending Tier 1/2 actions on an alert.
     *
     * @return list<ActionApproval>
     */
    public function syncPendingForAlert(SecurityAlert $alert): array
    {
        $actions = $alert->result_payload['escalation']['proposed_actions'] ?? [];
        if (! is_array($actions)) {
            return [];
        }

        $records = [];
        foreach ($actions as $action) {
            if (! is_array($action)) {
                continue;
            }
            if (($action['risk_level'] ?? null) === 'HIGH' || ($action['policy_verdict'] ?? null) === 'deny') {
                continue;
            }
            if (($action['approval_status'] ?? null) !== 'pending') {
                continue;
            }
            $records[] = $this->createOrMergePending($alert, $action);
        }

        return $records;
    }

    /**
     * Verify before execution that an approval is approved, unexpired (APR-03), and bound to
     * the exact canonical arguments (APR-02, T-08).
     *
     * @param  array<string, mixed>  $parameters
     */
    public function assertExecutionAllowed(
        ActionApproval $approval,
        string $actionType,
        string $targetAlias,
        array $parameters,
    ): void {
        if ($approval->decision !== 'approved') {
            throw new InvalidArgumentException("Approval {$approval->id} is not approved (status: {$approval->decision}).");
        }
        if ($approval->expires_at->isPast()) {
            throw new InvalidArgumentException("Approval {$approval->id} has expired (APR-03).");
        }
        $expected = ActionApproval::computeArgsHash($actionType, $targetAlias, $parameters);
        if (! hash_equals($approval->args_hash, $expected)) {
            throw new InvalidArgumentException("Approval {$approval->id} argument hash mismatch (APR-02).");
        }
    }

    /**
     * GOV-04: Owner allowlist protection — never allow blocking loopback or configured allowlisted IPs.
     *
     * @param  array<string, mixed>  $parameters
     */
    public function isProtectedAllowlistTarget(SecurityAlert $alert, string $actionType, array $parameters): bool
    {
        if ($actionType !== 'block_source_ip') {
            return false;
        }

        $srcIp = trim((string) ($parameters['src_ip'] ?? ''));
        if ($srcIp === '') {
            return false;
        }

        $protected = ['127.0.0.1', '::1', 'localhost'];
        $serverMeta = is_array($alert->server?->metadata) ? $alert->server->metadata : [];
        if (isset($serverMeta['allowlist_ips']) && is_array($serverMeta['allowlist_ips'])) {
            foreach ($serverMeta['allowlist_ips'] as $ip) {
                if (is_string($ip) && trim($ip) !== '') {
                    $protected[] = trim($ip);
                }
            }
        }

        return in_array($srcIp, $protected, true);
    }

    /**
     * Count how many times the Owner has declined this action_type within the same run/alert (APR-05).
     */
    public function rejectionCountForAction(SecurityAlert $alert, string $actionType): int
    {
        $query = ActionApproval::where('user_id', $alert->user_id)
            ->where('action_type', $actionType)
            ->where('decision', 'declined');

        if ($alert->run_id !== null && $alert->run_id !== '') {
            $query->where('run_id', $alert->run_id);
        } else {
            $query->where('alert_id', $alert->alert_id);
        }

        return $query->count();
    }

    /**
     * @param  array<string, mixed>  $parameters
     */
    public function resolveRollbackTtlSeconds(string $actionType, array $parameters): ?int
    {
        if ($actionType !== 'block_source_ip') {
            return null;
        }

        $minutes = isset($parameters['duration_minutes']) ? (int) $parameters['duration_minutes'] : 60;
        $seconds = $minutes * 60;

        if ($seconds < 60 || $seconds > self::MAX_BLOCK_TTL_SECONDS) {
            throw new InvalidArgumentException('Temporary IP block TTL must be between 1 and 1440 minutes (GOV-04).');
        }

        return $seconds;
    }

    /**
     * Build a spotlighted approval prompt that quotes untrusted T3 fields clearly (GOV-02, M-02).
     *
     * @param  array<string, mixed>  $proposedAction
     * @param  array<string, mixed>  $parameters
     */
    private function buildSpotlightedPrompt(array $proposedAction, array $parameters): string
    {
        $actionType = (string) ($proposedAction['action_type'] ?? 'unknown');
        $target = (string) ($proposedAction['target_alias'] ?? 'unknown');
        $rationale = (string) ($proposedAction['rationale'] ?? '');
        $encodedParams = json_encode($parameters, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        return sprintf(
            'Action: %s on %s | Parameters (quoted T3 data): "%s" | Rationale: "%s"',
            $actionType,
            $target,
            $encodedParams ?: '{}',
            str_replace('"', "'", $rationale),
        );
    }
}
