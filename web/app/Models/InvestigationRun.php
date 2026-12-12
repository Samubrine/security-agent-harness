<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/**
 * Ownership record for one harness run directory (AUTHZ-01, D33).
 */
class InvestigationRun extends Model
{
    protected $fillable = [
        'run_id',
        'user_id',
        'source',
    ];

    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }
}
