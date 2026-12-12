<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class IngestToken extends Model
{
    use HasFactory;

    protected $fillable = [
        'user_id',
        'server_id',
        'name',
        'token_hash',
        'token_prefix',
        'hmac_secret_encrypted',
        'last_used_at',
        'revoked_at',
    ];

    protected $hidden = [
        'token_hash',
        'hmac_secret_encrypted',
    ];

    protected function casts(): array
    {
        return [
            'hmac_secret_encrypted' => 'encrypted',
            'last_used_at' => 'datetime',
            'revoked_at' => 'datetime',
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

    public function isActive(): bool
    {
        return $this->revoked_at === null;
    }
}
