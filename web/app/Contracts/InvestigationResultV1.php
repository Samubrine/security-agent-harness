<?php

namespace App\Contracts;

use InvalidArgumentException;

/**
 * Frozen PHP DTO mirroring docs/contracts/investigation_result_v1.schema.json.
 */
final readonly class InvestigationResultV1
{
    public const PIPELINE_STATUSES = [
        'queued',
        'investigating',
        'filtered_noise',
        'awaiting_review',
        'out_of_scope',
        'awaiting_approval',
        'handled',
        'failed',
    ];

    public const GOVERNANCE_MODES = [
        'auto_executed',
        'awaiting_user_approval',
        'advisory',
        'denied',
        'not_triggered',
    ];

    public const DISPOSITIONS = [
        'confirmed_threat',
        'suspected_threat',
        'false_positive',
        'inconclusive',
    ];

    /**
     * @param  array<string, mixed>  $alertSummary
     * @param  array<string, mixed>|null  $investigation
     * @param  array<string, mixed>|null  $escalation
     */
    public function __construct(
        public string $schemaVersion,
        public string $alertId,
        public string $detectedAt,
        public string $processedAt,
        public string $pipelineStatus,
        public array $alertSummary,
        public ?array $investigation,
        public ?array $escalation,
        public ?string $error = null,
    ) {}

    /**
     * @param  array<string, mixed>  $payload
     */
    public static function fromArray(array $payload): self
    {
        if (($payload['schema_version'] ?? null) !== '1.0') {
            throw new InvalidArgumentException('schema_version must equal "1.0".');
        }

        $alertId = (string) ($payload['alert_id'] ?? '');
        if (! preg_match('/^[A-Za-z0-9._:-]{4,128}$/', $alertId)) {
            throw new InvalidArgumentException('alert_id does not match required pattern.');
        }

        $pipelineStatus = (string) ($payload['pipeline_status'] ?? '');
        if (! in_array($pipelineStatus, self::PIPELINE_STATUSES, true)) {
            throw new InvalidArgumentException("Invalid pipeline_status: {$pipelineStatus}.");
        }

        $alertSummary = $payload['alert_summary'] ?? null;
        if (! is_array($alertSummary) || ($alertSummary !== [] && array_is_list($alertSummary))) {
            throw new InvalidArgumentException('alert_summary must be an object.');
        }

        // Both timestamps are timezone-aware RFC 3339 date-times, as in siem_alert_v1.
        foreach (['detected_at', 'processed_at'] as $field) {
            $value = $payload[$field] ?? null;
            if (! is_string($value)
                || ! preg_match('/^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$/', $value)
                || date_create_immutable($value) === false) {
                throw new InvalidArgumentException("{$field} must be a timezone-aware RFC 3339 date-time.");
            }
        }

        $investigation = self::objectOrNull($payload, 'investigation');
        $escalation = self::objectOrNull($payload, 'escalation');

        if ($escalation !== null) {
            $mode = $escalation['governance_mode'] ?? null;
            if (! is_string($mode) || ! in_array($mode, self::GOVERNANCE_MODES, true)) {
                throw new InvalidArgumentException('escalation.governance_mode is invalid.');
            }
            if (! is_bool($escalation['triggered'] ?? null)) {
                throw new InvalidArgumentException('escalation.triggered must be a boolean.');
            }
        }
        if ($investigation !== null) {
            $disposition = $investigation['disposition'] ?? null;
            if (! is_string($disposition) || ! in_array($disposition, self::DISPOSITIONS, true)) {
                throw new InvalidArgumentException('investigation.disposition is invalid.');
            }
        }

        self::assertPipelineInvariants($pipelineStatus, $investigation, $escalation);

        return new self(
            schemaVersion: '1.0',
            alertId: $alertId,
            detectedAt: (string) ($payload['detected_at'] ?? ''),
            processedAt: (string) ($payload['processed_at'] ?? ''),
            pipelineStatus: $pipelineStatus,
            alertSummary: $alertSummary,
            investigation: $investigation,
            escalation: $escalation,
            error: isset($payload['error']) ? (string) $payload['error'] : null,
        );
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>|null
     */
    private static function objectOrNull(array $payload, string $key): ?array
    {
        $value = $payload[$key] ?? null;
        if ($value === null) {
            return null;
        }
        if (! is_array($value) || ($value !== [] && array_is_list($value))) {
            throw new InvalidArgumentException("{$key} must be an object or null.");
        }

        return $value;
    }

    /**
     * The `allOf` if/then blocks of investigation_result_v1.schema.json, per pipeline_status.
     *
     * @param  array<string, mixed>|null  $investigation
     * @param  array<string, mixed>|null  $escalation
     */
    private static function assertPipelineInvariants(string $status, ?array $investigation, ?array $escalation): void
    {
        if ($status === 'out_of_scope' && $investigation !== null) {
            throw new InvalidArgumentException('pipeline_status out_of_scope requires investigation=null.');
        }
        if (in_array($status, ['filtered_noise', 'awaiting_review', 'awaiting_approval', 'handled'], true) && $investigation === null) {
            throw new InvalidArgumentException("pipeline_status {$status} requires an investigation object.");
        }

        $actions = is_array($escalation['proposed_actions'] ?? null) ? $escalation['proposed_actions'] : [];
        $triggered = $escalation['triggered'] ?? null;
        $mode = $escalation['governance_mode'] ?? null;

        if (in_array($status, ['filtered_noise', 'awaiting_review', 'out_of_scope'], true)) {
            if ($escalation === null || $triggered !== false || $mode !== 'not_triggered' || $actions !== []) {
                throw new InvalidArgumentException("pipeline_status {$status} requires triggered=false, governance_mode=not_triggered and no proposed_actions.");
            }
        } elseif ($status === 'awaiting_approval') {
            if ($escalation === null || $triggered !== true || $mode !== 'awaiting_user_approval') {
                throw new InvalidArgumentException('pipeline_status awaiting_approval requires triggered=true and governance_mode=awaiting_user_approval.');
            }
        } elseif ($status === 'handled') {
            if ($escalation === null || $triggered !== true || ! in_array($mode, ['auto_executed', 'advisory', 'denied'], true) || $actions === []) {
                throw new InvalidArgumentException('pipeline_status handled requires triggered=true, an auto_executed/advisory/denied governance_mode and proposed_actions.');
            }
        }

        if ($mode === 'awaiting_user_approval'
            && ! self::anyAction($actions, fn (array $a) => in_array($a['approval_status'] ?? null, ['pending', 'approved'], true))) {
            throw new InvalidArgumentException('governance_mode awaiting_user_approval requires a pending or approved action.');
        }
        if ($mode === 'advisory'
            && ! self::anyAction($actions, fn (array $a) => ($a['approval_status'] ?? null) === 'advisory'
                && ($a['execution_result']['status'] ?? null) === 'not_executed')) {
            throw new InvalidArgumentException('governance_mode advisory requires an advisory, not_executed action.');
        }
        if ($mode === 'denied'
            && ! self::anyAction($actions, fn (array $a) => ($a['policy_verdict'] ?? null) === 'deny'
                && ($a['approval_status'] ?? null) === 'denied_by_policy'
                && ($a['execution_result']['status'] ?? null) === 'not_executed')) {
            throw new InvalidArgumentException('governance_mode denied requires a denied_by_policy, not_executed action.');
        }

        // GOV-01: HIGH-risk (Tier 3) actions are never allowed and never executed.
        foreach ($actions as $action) {
            if (is_array($action) && ($action['risk_level'] ?? null) === 'HIGH'
                && (($action['policy_verdict'] ?? null) !== 'deny'
                    || ! in_array($action['approval_status'] ?? null, ['advisory', 'denied_by_policy', 'declined'], true)
                    || ($action['execution_result']['status'] ?? null) !== 'not_executed')) {
                throw new InvalidArgumentException("HIGH-risk actions require policy_verdict='deny' and execution_result.status='not_executed'.");
            }
        }
    }

    /**
     * @param  array<int, mixed>  $actions
     */
    private static function anyAction(array $actions, \Closure $test): bool
    {
        foreach ($actions as $action) {
            if (is_array($action) && $test($action)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'schema_version' => $this->schemaVersion,
            'alert_id' => $this->alertId,
            'detected_at' => $this->detectedAt,
            'processed_at' => $this->processedAt,
            'pipeline_status' => $this->pipelineStatus,
            'alert_summary' => $this->alertSummary,
            'investigation' => $this->investigation,
            'escalation' => $this->escalation,
            'error' => $this->error,
        ];
    }
}
