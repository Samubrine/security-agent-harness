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
        'expires_at',
        'execution_result',
    ];

    protected function casts(): array
    {
        return [
            'parameters' => 'array',
            'rollback_ttl_seconds' => 'integer',
            'decided_at' => 'datetime',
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
     * Canonical SHA-256 binding over action_type, target_alias, and sorted parameters (APR-02).
     *
     * @param  array<string, mixed>  $parameters
     */
    public static function computeArgsHash(string $actionType, string $targetAlias, array $parameters = []): string
    {
        $sorted = self::ksortRecursive($parameters);
        $canonical = json_encode([
            'action_type' => $actionType,
            'target_alias' => $targetAlias,
            'parameters' => $sorted,
        ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        return hash('sha256', (string) $canonical);
    }

    /**
     * @param  array<mixed>  $data
     * @return array<mixed>
     */
    private static function ksortRecursive(array $data): array
    {
        if (! array_is_list($data)) {
            ksort($data);
        }
        foreach ($data as $key => $value) {
            if (is_array($value)) {
                $data[$key] = self::ksortRecursive($value);
            }
        }

        return $data;
    }
}
