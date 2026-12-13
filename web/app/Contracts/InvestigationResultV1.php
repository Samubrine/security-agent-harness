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
        if (! is_array($alertSummary)) {
            throw new InvalidArgumentException('alert_summary must be an object.');
        }

        $investigation = isset($payload['investigation']) && is_array($payload['investigation'])
            ? $payload['investigation']
            : null;
        $escalation = isset($payload['escalation']) && is_array($payload['escalation'])
            ? $payload['escalation']
            : null;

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
