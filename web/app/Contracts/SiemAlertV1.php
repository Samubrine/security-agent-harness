<?php

namespace App\Contracts;

use InvalidArgumentException;

/**
 * Frozen PHP DTO mirroring docs/contracts/siem_alert_v1.schema.json.
 */
final readonly class SiemAlertV1
{
    public const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];

    public const CATEGORIES = [
        'authentication',
        'web_attack',
        'port_scan',
        'service_anomaly',
        'vulnerability',
        'policy_drift',
        'other',
    ];

    /**
     * @param  array<string, mixed>  $rule
     * @param  array<string, mixed>  $target
     * @param  array<string, mixed>|null  $actor
     * @param  array<string, mixed>  $evidenceContext
     * @param  array<string, mixed>|null  $metadata
     */
    public function __construct(
        public string $schemaVersion,
        public string $alertId,
        public string $detectedAt,
        public string $siemSource,
        public array $rule,
        public array $target,
        public ?array $actor,
        public array $evidenceContext,
        public ?array $metadata = null,
    ) {}

    /**
     * @param  array<string, mixed>  $payload
     */
    public static function fromArray(array $payload): self
    {
        $schemaVersion = $payload['schema_version'] ?? null;
        if ($schemaVersion !== '1.0') {
            throw new InvalidArgumentException('schema_version must equal "1.0".');
        }

        $alertId = (string) ($payload['alert_id'] ?? '');
        if (! preg_match('/^[A-Za-z0-9._:-]{4,128}$/', $alertId)) {
            throw new InvalidArgumentException('alert_id does not match required pattern.');
        }

        $detectedAt = (string) ($payload['detected_at'] ?? '');
        $siemSource = (string) ($payload['siem_source'] ?? '');
        if ($detectedAt === '' || $siemSource === '' || strlen($siemSource) > 64) {
            throw new InvalidArgumentException('detected_at and siem_source are required.');
        }

        $rule = $payload['rule'] ?? null;
        $target = $payload['target'] ?? null;
        $evidenceContext = $payload['evidence_context'] ?? null;
        if (! is_array($rule) || ! is_array($target) || ! is_array($evidenceContext)) {
            throw new InvalidArgumentException('rule, target, and evidence_context must be objects.');
        }

        $severity = (string) ($rule['severity'] ?? '');
        if (! in_array($severity, self::SEVERITIES, true) || empty($rule['id']) || empty($rule['name'])) {
            throw new InvalidArgumentException('rule.id, rule.name, and valid rule.severity are required.');
        }

        $category = $rule['category'] ?? null;
        if ($category !== null && ! in_array($category, self::CATEGORIES, true)) {
            throw new InvalidArgumentException('rule.category is invalid.');
        }

        $hostAlias = (string) ($target['host_alias'] ?? '');
        if (! preg_match('/^[A-Za-z0-9._-]{1,64}$/', $hostAlias)) {
            throw new InvalidArgumentException('target.host_alias does not match required pattern.');
        }

        $excerpt = $evidenceContext['raw_excerpt'] ?? null;
        if (! is_array($excerpt) || count($excerpt) < 1 || count($excerpt) > 20) {
            throw new InvalidArgumentException('evidence_context.raw_excerpt must contain 1..20 lines.');
        }

        $actor = isset($payload['actor']) && is_array($payload['actor']) ? $payload['actor'] : null;
        $metadata = isset($payload['metadata']) && is_array($payload['metadata']) ? $payload['metadata'] : null;

        return new self(
            schemaVersion: '1.0',
            alertId: $alertId,
            detectedAt: $detectedAt,
            siemSource: $siemSource,
            rule: $rule,
            target: $target,
            actor: $actor,
            evidenceContext: $evidenceContext,
            metadata: $metadata,
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $out = [
            'schema_version' => $this->schemaVersion,
            'alert_id' => $this->alertId,
            'detected_at' => $this->detectedAt,
            'siem_source' => $this->siemSource,
            'rule' => $this->rule,
            'target' => $this->target,
        ];

        if ($this->actor !== null) {
            $out['actor'] = $this->actor;
        }

        $out['evidence_context'] = $this->evidenceContext;

        if ($this->metadata !== null) {
            $out['metadata'] = $this->metadata;
        }

        return $out;
    }
}
