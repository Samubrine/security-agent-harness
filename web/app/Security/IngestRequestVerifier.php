<?php

namespace App\Security;

use App\Models\IngestToken;
use Illuminate\Http\Request;

/**
 * Authenticates a Layer 1 ingest request (ING-01..04).
 *
 * Mirrors the reference verifier in harness/src/harness/siem/ingest.py::verify:
 *
 *   Authorization:     Bearer <token>
 *   X-AEGIS-Timestamp: <unix seconds>
 *   X-AEGIS-Signature: v1=<hex HMAC-SHA256(secret, "<timestamp>" + "." + <raw body bytes>)>
 *
 * The token is looked up by its SHA-256 hash; the signing secret is the token's own, stored
 * encrypted at rest. Fails closed: there is no configuration under which an unsigned request passes.
 */
final class IngestRequestVerifier
{
    public const SIGNATURE_VERSION = 'v1';

    public function __construct(private readonly int $toleranceSeconds = 300) {}

    public static function fromConfig(): self
    {
        return new self((int) config('agent.ingest.skew_seconds', 300));
    }

    /**
     * @return array{0: ?IngestToken, 1: ?string} the authenticated token, or null and a failure reason
     */
    public function verify(Request $request): array
    {
        $token = IngestToken::findActive((string) $request->bearerToken());
        if ($token === null) {
            return [null, 'invalid_token'];
        }

        $timestamp = (string) $request->header('X-AEGIS-Timestamp', '');
        if ($timestamp === '' || ! ctype_digit($timestamp) || strlen($timestamp) > 12) {
            return [null, 'missing_timestamp'];
        }
        if (abs(time() - (int) $timestamp) > $this->toleranceSeconds) {
            return [null, 'stale_timestamp'];
        }

        $signature = (string) $request->header('X-AEGIS-Signature', '');
        $expected = self::sign($request->getContent(), (string) $token->hmac_secret_encrypted, (int) $timestamp);
        if ($signature === '' || ! hash_equals($expected, $signature)) {
            return [null, 'bad_signature'];
        }

        return [$token, null];
    }

    public static function sign(string $rawBody, string $secret, int $timestamp): string
    {
        return self::SIGNATURE_VERSION.'='.hash_hmac('sha256', $timestamp.'.'.$rawBody, $secret);
    }
}
