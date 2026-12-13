<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;

class SecurityAlert extends Model
{
    use HasFactory;

    /**
     * @var list<string>
     */
    protected $fillable = [
        'user_id',
        'server_id',
        'alert_id',
        'siem_source',
        'rule_id',
        'rule_name',
        'rule_category',
        'siem_severity',
        'host_alias',
        'src_ip',
        'log_file',
        'pipeline_status',
        'disposition',
        'owner_resolution',
        'owner_resolved_at',
        'run_id',
        'detected_at',
        'processed_at',
        'inbound_payload',
        'result_payload',
        'action_receipts',
        'error_message',
    ];

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'detected_at' => 'datetime',
            'processed_at' => 'datetime',
            'owner_resolved_at' => 'datetime',
            'inbound_payload' => 'array',
            'result_payload' => 'array',
            'action_receipts' => 'array',
        ];
    }

    /** Owner decisions that close an alert. */
    public const RESOLUTIONS = ['resolved', 'not_a_threat'];

    /** The owner overrules the AI's "Disaring AI": the alert goes back to Belum ditangani. */
    public const MARKED_THREAT = 'marked_threat';

    /**
     * @return BelongsTo<User, SecurityAlert>
     */
    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }

    /**
     * @return BelongsTo<Server, SecurityAlert>
     */
    public function server(): BelongsTo
    {
        return $this->belongsTo(Server::class);
    }

    /**
     * @return HasMany<ActionApproval, SecurityAlert>
     */
    public function actionApprovals(): HasMany
    {
        return $this->hasMany(ActionApproval::class);
    }

    /**
     * Return a payload conforming to docs/contracts/investigation_result_v1.schema.json.
     *
     * @return array<string, mixed>
     */
    public function toContractArray(): array
    {
        if (is_array($this->result_payload) && isset($this->result_payload['schema_version'])) {
            return $this->result_payload;
        }

        return [
            'schema_version' => '1.0',
            'alert_id' => $this->alert_id,
            'detected_at' => $this->detected_at?->utc()->toIso8601String(),
            'processed_at' => ($this->processed_at ?? $this->updated_at ?? now())->utc()->toIso8601String(),
            'pipeline_status' => $this->pipeline_status,
            'alert_summary' => [
                'siem_source' => $this->siem_source,
                'rule_id' => $this->rule_id,
                'rule_name' => $this->rule_name,
                'siem_severity' => $this->siem_severity,
                'host_alias' => $this->host_alias,
                'src_ip' => $this->src_ip,
                'log_file' => $this->log_file,
            ],
            'investigation' => null,
            'escalation' => null,
            'error' => $this->error_message,
        ];
    }
}
