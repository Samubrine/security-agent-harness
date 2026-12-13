<?php

namespace App\Security;

use App\Models\Server;
use App\Support\Audit;
use Illuminate\Support\Facades\Http;
use InvalidArgumentException;
use Throwable;

/**
 * Dual-path server & container ownership verification (OWN-01..06, D32).
 *
 * - External servers MUST verify over HTTPS (`https://<address>/.well-known/aegis-verify.txt`)
 *   with TLS verification enabled (OWN-02, SVC-03) and re-verify every 30 days (OWN-05).
 * - Local/Docker containers (DVWA, Juice Shop, user containers) may verify via local HTTP
 *   challenge or explicit password-confirmed Owner consent (OWN-06), never for public addresses.
 */
final class ServerOwnershipVerifier
{
    public const WELL_KNOWN_PATH = '/.well-known/aegis-verify.txt';

    public function __construct(private readonly ScopeMinter $minter) {}

    /**
     * Issue a >=128-bit random verification token valid for 24 hours (OWN-01).
     */
    public function issueChallenge(Server $server): string
    {
        $token = 'aegis-verify-'.bin2hex(random_bytes(16)); // 128 bits entropy
        $ttlHours = (int) config('agent.ownership.token_ttl_hours', 24);

        $server->forceFill([
            'verification_token' => $token,
            'verification_token_expires_at' => now()->addHours($ttlHours),
            'verification_status' => $server->isCurrentlyVerified() ? 'verified' : 'pending',
        ])->save();

        Audit::record('server.verification_challenge_issued', $server->user_id, 'user', $server, [
            'alias' => $server->alias,
            'kind' => $server->kind,
        ]);

        return $token;
    }

    /**
     * Verify an external server over HTTPS with strict TLS verification (OWN-02, OWN-05, SVC-03).
     *
     * On success, marks the server verified (30-day re-verification window) and auto-mints the
     * Owner's Ed25519-signed scope (OWN-03). On failure for a previously verified server, marks
     * it expired and re-mints the scope so it is removed from active scanning (OWN-05).
     */
    public function verifyExternal(Server $server): bool
    {
        $wasVerified = $server->isVerified();
        $address = $this->sanitizeAddress($server->address);
        if ($address === null) {
            return $this->failVerification($server, 'invalid_address', $wasVerified);
        }

        $token = (string) ($server->verification_token ?? '');
        if ($token === '' || ($server->verification_token_expires_at !== null && $server->verification_token_expires_at->isPast())) {
            return $this->failVerification($server, 'token_missing_or_expired', $wasVerified);
        }

        $url = 'https://'.$address.self::WELL_KNOWN_PATH;
        $timeout = (int) config('agent.ownership.http_timeout', 10);

        try {
            // SVC-03: never call withoutVerifying(); TLS certificate verification stays enabled.
            $response = Http::timeout($timeout)->get($url);
        } catch (Throwable) {
            return $this->failVerification($server, 'https_request_failed', $wasVerified);
        }

        if (! $response->successful()) {
            return $this->failVerification($server, 'http_status_'.$response->status(), $wasVerified);
        }

        if (! hash_equals($token, trim($response->body()))) {
            return $this->failVerification($server, 'token_mismatch', $wasVerified);
        }

        $reverifyDays = (int) config('agent.ownership.reverify_days', 30);
        $server->forceFill([
            'verification_status' => 'verified',
            'verification_method' => 'https_well_known',
            'verified_at' => now(),
            'reverify_due_at' => now()->addDays($reverifyDays),
        ])->save();

        $this->minter->mintForUser($server->user);

        Audit::record('server.verified', $server->user_id, 'user', $server, [
            'alias' => $server->alias,
            'method' => 'https_well_known',
        ]);

        return true;
    }

    /**
     * Verify a local/Docker container via Owner password-confirmed consent or local HTTP challenge (OWN-06, D32).
     *
     * Strictly refuses external/public addresses — those MUST use `verifyExternal()` over HTTPS.
     */
    public function verifyLocalDocker(Server $server, bool $ownerConfirmedPassword, bool $useHttpChallenge = false): bool
    {
        if (! config('agent.ownership.allow_local_docker', true)) {
            throw new InvalidArgumentException('Local/Docker verification path is disabled.');
        }
        if ($server->kind !== 'docker_local') {
            throw new InvalidArgumentException('External servers must verify over HTTPS (OWN-02), not the local/Docker path.');
        }

        $address = $this->sanitizeAddress($server->address);
        if ($address === null || ! self::isLocalOrDockerAddress($address)) {
            throw new InvalidArgumentException('Public addresses must verify over HTTPS (OWN-02), not the local/Docker path.');
        }

        if ($useHttpChallenge) {
            $token = (string) ($server->verification_token ?? '');
            if ($token === '' || ($server->verification_token_expires_at !== null && $server->verification_token_expires_at->isPast())) {
                return $this->failVerification($server, 'token_missing_or_expired', $server->isVerified());
            }
            $url = 'http://'.$address.self::WELL_KNOWN_PATH;
            try {
                $response = Http::timeout((int) config('agent.ownership.http_timeout', 10))->get($url);
            } catch (Throwable) {
                return $this->failVerification($server, 'local_http_failed', $server->isVerified());
            }
            if (! $response->successful() || ! hash_equals($token, trim($response->body()))) {
                return $this->failVerification($server, 'local_token_mismatch', $server->isVerified());
            }
            $method = 'local_http_challenge';
        } else {
            if (! $ownerConfirmedPassword) {
                return $this->failVerification($server, 'owner_password_consent_required', $server->isVerified());
            }
            $method = 'local_docker_consent';
        }

        $reverifyDays = (int) config('agent.ownership.reverify_days', 30);
        $server->forceFill([
            'verification_status' => 'verified',
            'verification_method' => $method,
            'verified_at' => now(),
            'reverify_due_at' => now()->addDays($reverifyDays),
        ])->save();

        $this->minter->mintForUser($server->user);

        Audit::record('server.verified', $server->user_id, 'user', $server, [
            'alias' => $server->alias,
            'method' => $method,
        ]);

        return true;
    }

    /**
     * Re-verify all external servers whose 30-day verification window has elapsed (OWN-05).
     */
    public function reverifyDueServers(): int
    {
        $due = Server::where('kind', 'external')
            ->where('verification_status', 'verified')
            ->whereNotNull('reverify_due_at')
            ->where('reverify_due_at', '<=', now())
            ->with('user')
            ->get();

        $checked = 0;
        foreach ($due as $server) {
            $this->verifyExternal($server);
            $checked++;
        }

        return $checked;
    }

    /**
     * True for loopback, RFC1918 private IPs, `localhost`, `.local`/`.internal`, or single-label
     * Docker container names (`dvwa`, `juice-shop`, `lab-web-01`). False for public IPs/domains.
     */
    public static function isLocalOrDockerAddress(string $address): bool
    {
        $host = strtolower(trim($address));
        // Strip optional :port suffix (e.g., juice-shop:3000)
        if (str_contains($host, ':') && ! str_contains($host, ']')) {
            [$host] = explode(':', $host, 2);
        }

        if ($host === 'localhost' || str_ends_with($host, '.local') || str_ends_with($host, '.internal')) {
            return true;
        }

        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            // Public IP check: FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE succeeds ONLY for public IPs.
            $isPublic = filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;

            return ! $isPublic;
        }

        // Single-label Docker service/container name (no dots, safe hostname chars).
        return (bool) preg_match('/^[a-z0-9][a-z0-9_-]{0,62}$/', $host);
    }

    private function sanitizeAddress(string $address): ?string
    {
        $trimmed = trim($address);
        if ($trimmed === '' || preg_match('/[\s\/\\\\@?#:]/', preg_replace('/:\d{1,5}$/', '', $trimmed) ?? $trimmed)) {
            return null;
        }
        if (str_contains($trimmed, '://')) {
            return null;
        }

        return $trimmed;
    }

    private function failVerification(Server $server, string $reason, bool $wasVerified): bool
    {
        if ($wasVerified) {
            $server->forceFill([
                'verification_status' => 'expired',
                'scope_ref' => null,
            ])->save();
            // OWN-05: remove the server from active scope when re-verification fails.
            if ($server->user !== null && is_file((string) config('agent.harness.private_key'))) {
                $this->minter->mintForUser($server->user);
            }
        }

        Audit::record('server.verification_failed', $server->user_id, 'user', $server, [
            'alias' => $server->alias,
            'reason' => $reason,
        ]);

        return false;
    }
}
