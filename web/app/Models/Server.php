<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;

class Server extends Model
{
    use HasFactory;

    protected $fillable = [
        'user_id',
        'name',
        'alias',
        'address',
        'kind',
        'verification_status',
        'verification_method',
        'verification_token',
        'verification_token_expires_at',
        'verified_at',
        'reverify_due_at',
        'scope_ref',
        'metadata',
    ];

    protected $hidden = [
        'verification_token',
    ];

    protected function casts(): array
    {
        return [
            'verification_token_expires_at' => 'datetime',
            'verified_at' => 'datetime',
            'reverify_due_at' => 'datetime',
            'metadata' => 'array',
        ];
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }

    public function ingestTokens(): HasMany
    {
        return $this->hasMany(IngestToken::class);
    }

    public function securityAlerts(): HasMany
    {
        return $this->hasMany(SecurityAlert::class);
    }

    public function actionApprovals(): HasMany
    {
        return $this->hasMany(ActionApproval::class);
    }

    public function isVerified(): bool
    {
        return $this->verification_status === 'verified';
    }

    /**
     * Whether this server currently holds active-scan verification authority (OWN-04, OWN-05).
     */
    public function isCurrentlyVerified(): bool
    {
        if ($this->verification_status !== 'verified') {
            return false;
        }

        return $this->reverify_due_at === null || $this->reverify_due_at->isFuture();
    }
}
