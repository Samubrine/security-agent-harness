<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Concerns\HasUuids;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class ActionApproval extends Model
{
    use HasFactory, HasUuids;

    public $incrementing = false;

    protected $keyType = 'string';

    protected $fillable = [
        'id',
        'user_id',
        'security_alert_id',
        'server_id',
        'alert_id',
        'run_id',
        'action_id',
        'action_type',
        'target_alias',
        'parameters',
        'args_hash',
        'prompt_shown',
        'rollback_ttl_seconds',
        'decision',
        'decided_at',
        'password_confirmed_at',
        'expires_at',
        'execution_result',
    ];

    protected function casts(): array
    {
        return [
            'parameters' => 'array',
            'rollback_ttl_seconds' => 'integer',
            'decided_at' => 'datetime',
            'password_confirmed_at' => 'datetime',
            'expires_at' => 'datetime',
            'execution_result' => 'array',
        ];
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }

    public function securityAlert(): BelongsTo
    {
        return $this->belongsTo(SecurityAlert::class);
    }

    public function server(): BelongsTo
    {
        return $this->belongsTo(Server::class);
    }

    /**
     * Envelope metadata keys excluded from APR-02 SHA-256 argument binding
     * (mirrors `harness.escalation.tiers.ENVELOPE_METADATA_KEYS`).
     *
     * @var list<string>
     */
    public const ENVELOPE_METADATA_KEYS = [
        'template_id',
        'tier',
        'expires_at',
        'args_sha256',
        'rollback_action',
        'rollback_params',
        'spotlighted_t3_excerpt',
    ];

    /**
     * Canonical SHA-256 binding matching Python `harness.escalation.tiers.canonical_action_hash` (APR-02).
     *
     * @param  array<string, mixed>  $parameters
     */
    public static function computeArgsHash(
        string $actionType,
        string $targetAlias,
        array $parameters = [],
        ?string $templateId = null,
    ): string {
        $resolvedTemplateId = $templateId ?? (is_string($parameters['template_id'] ?? null) ? $parameters['template_id'] : '');
        $stripped = array_diff_key($parameters, array_flip(self::ENVELOPE_METADATA_KEYS));
        $sorted = self::ksortRecursive($stripped);

        $payload = [
            'action_type' => $actionType,
            'parameters' => $sorted === [] ? (object) [] : $sorted,
            'target_alias' => $targetAlias,
            'template_id' => $resolvedTemplateId,
        ];
        ksort($payload, SORT_STRING);

        $canonical = json_encode(
            $payload,
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_LINE_TERMINATORS | JSON_PRESERVE_ZERO_FRACTION,
        );

        return hash('sha256', (string) $canonical);
    }

    /**
     * @param  array<mixed>  $data
     * @return array<mixed>
     */
    private static function ksortRecursive(array $data): array
    {
        if (! array_is_list($data)) {
            ksort($data, SORT_STRING);
        }
        foreach ($data as $key => $value) {
            if (is_array($value)) {
                $data[$key] = self::ksortRecursive($value);
            }
        }

        return $data;
    }
}
