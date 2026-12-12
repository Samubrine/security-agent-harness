<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;

class SecurityAlert extends Model
{
    use HasFactory;

    protected $fillable = [
        'alert_id',
        'user_id',
        'server_id',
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
        'overall_severity',
        'run_id',
        'inbound_payload',
        'investigation',
        'escalation',
        'filter_reason',
        'error',
        'detected_at',
        'processed_at',
        'closed_at',
    ];

    protected function casts(): array
    {
        return [
            'inbound_payload' => 'array',
            'investigation' => 'array',
            'escalation' => 'array',
            'detected_at' => 'datetime',
            'processed_at' => 'datetime',
            'closed_at' => 'datetime',
        ];
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }

    public function server(): BelongsTo
    {
        return $this->belongsTo(Server::class);
    }

    public function actionApprovals(): HasMany
    {
        return $this->hasMany(ActionApproval::class);
    }
}
