<?php

namespace App\Support;

use App\Models\AuditLog;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use Throwable;

/**
 * Append-only security event log (AUD-01..03).
 *
 * Writing an audit record never blocks the action being audited: a failure is reported to the
 * application log instead. Context values whose key looks like a secret are dropped before they
 * are stored (AUD-03).
 */
final class Audit
{
    private const SECRET_KEYS = '/pass(word)?|secret|token|signature|authorization|api[_-]?key|cookie/i';

    /**
     * @param  'user'|'system'|'siem_token'|'anonymous'  $actorType
     * @param  array<string, mixed>  $context
     */
    public static function record(
        string $event,
        ?int $userId = null,
        string $actorType = 'user',
        ?Model $subject = null,
        array $context = [],
    ): void {
        try {
            $request = request();

            AuditLog::create([
                'user_id' => $userId,
                'event_type' => $event,
                'actor_type' => $actorType,
                'subject_type' => $subject ? $subject::class : null,
                'subject_id' => $subject?->getKey() !== null ? (string) $subject->getKey() : null,
                'ip_address' => $request?->ip(),
                'user_agent' => $request?->userAgent() !== null ? Str::limit($request->userAgent(), 512, '') : null,
                'context' => $context === [] ? null : self::scrub($context),
            ]);
        } catch (Throwable $e) {
            Log::warning('Audit log write failed', ['event' => $event, 'error' => $e->getMessage()]);
        }
    }

    /**
     * @param  array<array-key, mixed>  $context
     * @return array<array-key, mixed>
     */
    private static function scrub(array $context): array
    {
        $clean = [];
        foreach ($context as $key => $value) {
            if (is_string($key) && preg_match(self::SECRET_KEYS, $key)) {
                continue;
            }
            $clean[$key] = is_array($value) ? self::scrub($value) : $value;
        }

        return $clean;
    }
}
