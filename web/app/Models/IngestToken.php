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

    public const TOKEN_PREFIX = 'aegis_it_';

    /**
     * Issue a Bearer token and its HMAC signing secret for one server (ING-01, #9 decision).
     *
     * Only the token's SHA-256 hash is stored; the secret is stored encrypted because the verifier
     * must recompute the HMAC with it. Both plaintext values are returned once and never again.
     *
     * @return array{0: self, 1: string, 2: string} [model, plaintext token, plaintext secret]
     */
    public static function issue(Server $server, string $name = 'default'): array
    {
        $token = self::TOKEN_PREFIX.bin2hex(random_bytes(24));
        $secret = bin2hex(random_bytes(32));

        $model = self::create([
            'user_id' => $server->user_id,
            'server_id' => $server->id,
            'name' => $name,
            'token_hash' => hash('sha256', $token),
            'token_prefix' => substr($token, 0, 16),
            'hmac_secret_encrypted' => $secret,
        ]);

        return [$model, $token, $secret];
    }

    /**
     * The active (not revoked) token whose hash matches $plaintext, if any.
     */
    public static function findActive(string $plaintext): ?self
    {
        if ($plaintext === '') {
            return null;
        }

        return self::where('token_hash', hash('sha256', $plaintext))->whereNull('revoked_at')->first();
    }

    public function revoke(): void
    {
        $this->forceFill(['revoked_at' => now()])->save();
    }
}
