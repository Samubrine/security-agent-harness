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

        $detectedAt = $payload['detected_at'] ?? null;
        $siemSource = $payload['siem_source'] ?? null;
        if (! is_string($detectedAt) || ! is_string($siemSource) || $siemSource === '' || strlen($siemSource) > 64) {
            throw new InvalidArgumentException('detected_at and siem_source are required strings.');
        }
        // RFC 3339 with an explicit offset: a naive timestamp is ambiguous evidence time.
        if (! preg_match('/^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$/', $detectedAt)
            || date_create_immutable($detectedAt) === false) {
            throw new InvalidArgumentException('detected_at must be a timezone-aware RFC 3339 date-time.');
        }

        $rule = $payload['rule'] ?? null;
        $target = $payload['target'] ?? null;
        $evidenceContext = $payload['evidence_context'] ?? null;
        foreach ([$rule, $target, $evidenceContext] as $object) {
            if (! is_array($object) || ($object !== [] && array_is_list($object))) {
                throw new InvalidArgumentException('rule, target, and evidence_context must be objects.');
            }
        }

        $severity = $rule['severity'] ?? null;
        $ruleId = $rule['id'] ?? null;
        $ruleName = $rule['name'] ?? null;
        if (! is_string($severity) || ! in_array($severity, self::SEVERITIES, true)
            || ! is_string($ruleId) || $ruleId === '' || strlen($ruleId) > 64
            || ! is_string($ruleName) || $ruleName === '' || strlen($ruleName) > 200) {
            throw new InvalidArgumentException('rule.id, rule.name, and valid rule.severity are required.');
        }

        $category = $rule['category'] ?? null;
        if ($category !== null && (! is_string($category) || ! in_array($category, self::CATEGORIES, true))) {
            throw new InvalidArgumentException('rule.category is invalid.');
        }

        $hostAlias = $target['host_alias'] ?? null;
        if (! is_string($hostAlias) || ! preg_match('/^[A-Za-z0-9._-]{1,64}$/', $hostAlias)) {
            throw new InvalidArgumentException('target.host_alias does not match required pattern.');
        }

        $portHint = $target['port_hint'] ?? null;
        if ($portHint !== null && (! is_int($portHint) || $portHint < 1 || $portHint > 65535)) {
            throw new InvalidArgumentException('target.port_hint must be an integer 1..65535.');
        }

        $excerpt = $evidenceContext['raw_excerpt'] ?? null;
        if (! is_array($excerpt) || ! array_is_list($excerpt) || count($excerpt) < 1 || count($excerpt) > 20) {
            throw new InvalidArgumentException('evidence_context.raw_excerpt must contain 1..20 lines.');
        }
        foreach ($excerpt as $line) {
            if (! is_string($line) || mb_strlen($line, 'UTF-8') > 2048) {
                throw new InvalidArgumentException('evidence_context.raw_excerpt lines must be strings of at most 2048 characters.');
            }
        }

        $actor = $payload['actor'] ?? null;
        if ($actor !== null && (! is_array($actor) || ($actor !== [] && array_is_list($actor)))) {
            throw new InvalidArgumentException('actor must be an object or null.');
        }
        $metadata = $payload['metadata'] ?? null;
        if ($metadata !== null && (! is_array($metadata) || ($metadata !== [] && array_is_list($metadata)))) {
            throw new InvalidArgumentException('metadata must be an object or null.');
        }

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
