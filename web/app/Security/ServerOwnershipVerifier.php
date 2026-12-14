<?php

namespace App\Security;

use App\Models\Server;
use App\Support\Audit;
use Closure;
use Illuminate\Support\Facades\Http;
use InvalidArgumentException;
use Throwable;

/**
 * Dual-path server & container ownership verification (OWN-01..06, D32).
 *
 * - External servers MUST verify over HTTPS (`https://<address>/.well-known/aegis-verify.txt`)
 *   with TLS verification enabled, no redirects, and server-side IP resolution pinned via
 *   CURLOPT_RESOLVE (OWN-02, SVC-03) and re-verify every 30 days (OWN-05).
 * - Local/Docker containers (DVWA, Juice Shop, user containers) may verify via local HTTP
 *   challenge or explicit password-confirmed Owner consent (OWN-06), never for public or
 *   metadata/link-local addresses.
 */
final class ServerOwnershipVerifier
{
    public const WELL_KNOWN_PATH = '/.well-known/aegis-verify.txt';

    private ?Closure $dnsResolver = null;

    public function __construct(private readonly ScopeMinter $minter) {}

    /**
     * Override DNS resolution in tests to deterministically test hostname & DNS-rebinding guards.
     */
    public function setDnsResolver(?callable $resolver): void
    {
        $this->dnsResolver = $resolver !== null ? Closure::fromCallable($resolver) : null;
    }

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
     * Verify an external server over HTTPS with strict TLS verification, no redirects, and pinned IP
     * resolution (OWN-02, OWN-05, SVC-03).
     */
    public function verifyExternal(Server $server, bool $isReverification = false): bool
    {
        $wasVerified = $server->isVerified();
        $address = $this->sanitizeAddress($server->address);
        if ($address === null || ! self::isAllowedExternalAddress($address)) {
            return $this->failVerification($server, 'invalid_external_address', $wasVerified);
        }

        $meta = is_array($server->metadata) ? $server->metadata : [];
        $expectedToken = (string) ($server->verification_token ?? '');
        $reverifyHash = is_string($meta['reverify_token_hash'] ?? null) ? $meta['reverify_token_hash'] : '';

        if ($isReverification) {
            if ($reverifyHash === '' && $expectedToken !== '') {
                $reverifyHash = hash('sha256', $expectedToken);
            }
            if ($reverifyHash === '') {
                return $this->failVerification($server, 'reverify_token_missing', $wasVerified);
            }
        } else {
            if ($expectedToken === '' || ($server->verification_token_expires_at !== null && $server->verification_token_expires_at->isPast())) {
                return $this->failVerification($server, 'token_missing_or_expired', $wasVerified);
            }
        }

        [$host, $port] = self::splitHostPort($address, 443);
        $resolvedIp = $this->resolveHostIp($host);
        if ($resolvedIp === null || ! self::isPublicIp($resolvedIp)) {
            return $this->failVerification($server, 'resolved_ip_not_public', $wasVerified);
        }

        $url = 'https://'.$address.self::WELL_KNOWN_PATH;
        $timeout = (int) config('agent.ownership.http_timeout', 10);

        try {
            // SVC-03: TLS verification stays enabled; redirects are disabled; connection is pinned to resolved IP.
            $response = Http::timeout($timeout)
                ->withoutRedirecting()
                ->withOptions($this->curlPinOptions($host, $port, $resolvedIp))
                ->get($url);
        } catch (Throwable) {
            return $this->failVerification($server, 'https_request_failed', $wasVerified, transient: $isReverification);
        }

        if ($response->status() >= 500) {
            return $this->failVerification($server, 'http_status_'.$response->status(), $wasVerified, transient: $isReverification);
        }

        if (! $response->successful()) {
            return $this->failVerification($server, 'http_status_'.$response->status(), $wasVerified);
        }

        $body = trim($response->body());
        $matched = $isReverification
            ? hash_equals($reverifyHash, hash('sha256', $body))
            : hash_equals($expectedToken, $body);

        if (! $matched) {
            return $this->failVerification($server, 'token_mismatch', $wasVerified);
        }

        $reverifyDays = (int) config('agent.ownership.reverify_days', 30);
        unset($meta['ip']); // Never trust user-supplied IP metadata.
        $meta['verified_ip'] = $resolvedIp;
        $meta['reverify_token_hash'] = hash('sha256', $body);
        $meta['reverify_failures'] = 0;

        $server->forceFill([
            'verification_status' => 'verified',
            'verification_method' => 'https_well_known',
            'verification_token' => null,
            'verification_token_expires_at' => null,
            'verified_at' => now(),
            'reverify_due_at' => now()->addDays($reverifyDays),
            'metadata' => $meta,
        ])->save();

        $this->minter->mintForUser($server->user);

        Audit::record('server.verified', $server->user_id, 'user', $server, [
            'alias' => $server->alias,
            'method' => 'https_well_known',
            'verified_ip' => $resolvedIp,
        ]);

        return true;
    }

    /**
     * Verify a local/Docker container via Owner password-confirmed consent or local HTTP challenge (OWN-06, D32).
     *
     * Strictly refuses external/public or metadata/link-local addresses.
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
            throw new InvalidArgumentException('Public or reserved non-local addresses must not use the local/Docker path (OWN-02).');
        }

        [$host, $port] = self::splitHostPort($address, 80);
        $resolvedIp = $this->resolveHostIp($host);
        if ($resolvedIp === null || ! self::isSafeLocalOrDockerIp($resolvedIp)) {
            throw new InvalidArgumentException('Resolved target IP is not a permitted local/Docker private or loopback address.');
        }

        if ($useHttpChallenge) {
            $token = (string) ($server->verification_token ?? '');
            if ($token === '' || ($server->verification_token_expires_at !== null && $server->verification_token_expires_at->isPast())) {
                return $this->failVerification($server, 'token_missing_or_expired', $server->isVerified());
            }
            $url = 'http://'.$address.self::WELL_KNOWN_PATH;
            try {
                $response = Http::timeout((int) config('agent.ownership.http_timeout', 10))
                    ->withoutRedirecting()
                    ->withOptions($this->curlPinOptions($host, $port, $resolvedIp))
                    ->get($url);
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
        $meta = is_array($server->metadata) ? $server->metadata : [];
        unset($meta['ip']);
        $meta['verified_ip'] = $resolvedIp;

        $server->forceFill([
            'verification_status' => 'verified',
            'verification_method' => $method,
            'verification_token' => null,
            'verification_token_expires_at' => null,
            'verified_at' => now(),
            'reverify_due_at' => now()->addDays($reverifyDays),
            'metadata' => $meta,
        ])->save();

        $this->minter->mintForUser($server->user);

        Audit::record('server.verified', $server->user_id, 'user', $server, [
            'alias' => $server->alias,
            'method' => $method,
            'verified_ip' => $resolvedIp,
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
            $this->verifyExternal($server, isReverification: true);
            $checked++;
        }

        return $checked;
    }

    /**
     * True only for globally routable public IPs (excludes RFC1918, loopback, CGNAT 100.64.0.0/10,
     * link-local 169.254.0.0/16 & fe80::/10, ULA fc00::/7, unspecified 0.0.0.0 & ::, multicast,
     * benchmark 198.18.0.0/15, IETF protocol 192.0.0.0/24, NAT64 64:ff9b::/96, 6to4 2002::/16,
     * and documentation 2001:db8::/32).
     */
    public static function isPublicIp(string $ip): bool
    {
        $ip = trim($ip, " \t\n\r\0\x0B[]");
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return false;
        }

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            $long = ip2long($ip);
            if ($long === false) {
                return false;
            }
            $u = $long & 0xFFFFFFFF;
            if (
                ($u & 0xFFC00000) === 0x64400000      // 100.64.0.0/10 (CGNAT)
                || ($u & 0xF0000000) === 0xE0000000   // 224.0.0.0/4 (multicast)
                || ($u & 0xFFFE0000) === 0xC6120000   // 198.18.0.0/15 (benchmark)
                || ($u & 0xFFFFFF00) === 0xC0000000   // 192.0.0.0/24 (IETF protocol assignments)
            ) {
                return false;
            }
        } elseif (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            $packed = @inet_pton($ip);
            if ($packed === false || strlen($packed) !== 16) {
                return false;
            }
            $hex = bin2hex($packed);
            if (
                str_starts_with($hex, '0064ff9b0000000000000000') // 64:ff9b::/96 (NAT64)
                || str_starts_with($hex, '2002')                  // 2002::/16 (6to4)
                || str_starts_with($hex, '20010db8')              // 2001:db8::/32 (documentation)
                || str_starts_with($hex, 'ff')                    // ff00::/8 (multicast)
                || str_starts_with($hex, '00000000000000000000ffff') // ::ffff:0:0/96 (IPv4-mapped)
            ) {
                return false;
            }
        }

        return true;
    }

    /**
     * True ONLY for RFC1918 private IPs (10/8, 172.16/12, 192.168/16) and loopback (127/8, ::1).
     * Rejects public IPs, cloud metadata (169.254.169.254), 0.0.0.0, CGNAT (100.64/10), fe80::, fc00::.
     */
    public static function isSafeLocalOrDockerIp(string $ip): bool
    {
        $ip = trim($ip, " \t\n\r\0\x0B[]");
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            $long = ip2long($ip);
            if ($long === false) {
                return false;
            }
            $u = $long & 0xFFFFFFFF;
            $isRfc1918 = (($u & 0xFF000000) === 0x0A000000)       // 10.0.0.0/8
                || (($u & 0xFFF00000) === 0xAC100000)              // 172.16.0.0/12
                || (($u & 0xFFFF0000) === 0xC0A80000);             // 192.168.0.0/16
            $isLoopback = ($u & 0xFF000000) === 0x7F000000;        // 127.0.0.0/8

            return $isRfc1918 || $isLoopback;
        }

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            $packed = @inet_pton($ip);

            return $packed !== false && $packed === inet_pton('::1');
        }

        return false;
    }

    /**
     * True for loopback/RFC1918 IPs, `localhost`, `.local`/`.internal`, or safe single-label
     * Docker container names (`dvwa`, `juice-shop`, `lab-web-01`). False for public, metadata,
     * link-local, ULA, CGNAT, or unspecified addresses.
     */
    public static function isLocalOrDockerAddress(string $address): bool
    {
        [$host, $port] = self::splitHostPort(strtolower(trim($address)), 80);
        if ($host === '' || $port < 1 || $port > 65535) {
            return false;
        }

        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return self::isSafeLocalOrDockerIp($host);
        }

        if ($host === 'localhost' || str_ends_with($host, '.local') || str_ends_with($host, '.internal')) {
            return true;
        }

        // Single-label Docker service/container name (no dots, not all digits).
        return ! ctype_digit($host) && (bool) preg_match('/^[a-z0-9][a-z0-9_-]{0,62}$/', $host);
    }

    /**
     * True only for public IP literals or multi-label public domain names (SSRF guard for external servers).
     */
    public static function isAllowedExternalAddress(string $address): bool
    {
        [$host, $port] = self::splitHostPort(strtolower(trim($address)), 443);
        if ($host === '' || $port < 1 || $port > 65535) {
            return false;
        }

        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return self::isPublicIp($host);
        }

        if ($host === 'localhost' || str_ends_with($host, '.local') || str_ends_with($host, '.internal') || ! str_contains($host, '.')) {
            return false;
        }

        return (bool) preg_match('/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/', $host);
    }

    public function resolveHostIp(string $host): ?string
    {
        $clean = trim($host, " \t\n\r\0\x0B[]");
        if (filter_var($clean, FILTER_VALIDATE_IP) !== false) {
            return $clean;
        }

        if ($this->dnsResolver !== null) {
            $ip = ($this->dnsResolver)($clean);

            return is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP) !== false ? $ip : null;
        }

        if (strtolower($clean) === 'localhost') {
            return '127.0.0.1';
        }

        $records = @dns_get_record($clean, DNS_A);
        if (is_array($records)) {
            foreach ($records as $rec) {
                if (isset($rec['ip']) && is_string($rec['ip']) && filter_var($rec['ip'], FILTER_VALIDATE_IP) !== false) {
                    return $rec['ip'];
                }
            }
        }

        $resolved = gethostbyname($clean);

        return ($resolved !== $clean && filter_var($resolved, FILTER_VALIDATE_IP) !== false) ? $resolved : null;
    }

    /**
     * @return array{0: string, 1: int}
     */
    public static function splitHostPort(string $address, int $defaultPort): array
    {
        $trimmed = trim($address);
        if (str_starts_with($trimmed, '[')) {
            $end = strpos($trimmed, ']');
            if ($end === false) {
                return ['', $defaultPort];
            }
            $host = substr($trimmed, 1, $end - 1);
            $rest = substr($trimmed, $end + 1);
            $port = (str_starts_with($rest, ':') && ctype_digit(substr($rest, 1)))
                ? (int) substr($rest, 1)
                : $defaultPort;

            return [$host, $port];
        }

        if (filter_var($trimmed, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            return [$trimmed, $defaultPort];
        }

        if (substr_count($trimmed, ':') === 1) {
            [$host, $portStr] = explode(':', $trimmed, 2);
            if (ctype_digit($portStr)) {
                return [$host, (int) $portStr];
            }
        }

        return [$trimmed, $defaultPort];
    }

    /**
     * @return array<string, mixed>
     */
    private function curlPinOptions(string $host, int $port, string $resolvedIp): array
    {
        if (! defined('CURLOPT_RESOLVE') || filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return [];
        }

        return [
            'curl' => [
                CURLOPT_RESOLVE => ["{$host}:{$port}:{$resolvedIp}"],
            ],
        ];
    }

    private function sanitizeAddress(string $address): ?string
    {
        $trimmed = trim($address);
        if ($trimmed === '' || str_contains($trimmed, '://') || preg_match('/[\s\/\\\\@?#]/', $trimmed)) {
            return null;
        }

        [$host, $port] = self::splitHostPort($trimmed, 443);
        if ($host === '' || $port < 1 || $port > 65535) {
            return null;
        }

        return $trimmed;
    }

    private function failVerification(Server $server, string $reason, bool $wasVerified, bool $transient = false): bool
    {
        if ($wasVerified) {
            $meta = is_array($server->metadata) ? $server->metadata : [];
            $graceThreshold = max(1, (int) config('agent.ownership.reverify_grace_failures', 3));

            if ($transient) {
                $failures = (int) ($meta['reverify_failures'] ?? 0) + 1;
                $meta['reverify_failures'] = $failures;
                if ($failures < $graceThreshold) {
                    $server->forceFill(['metadata' => $meta])->save();
                    Audit::record('server.reverification_transient_failure', $server->user_id, 'system', $server, [
                        'alias' => $server->alias,
                        'reason' => $reason,
                        'failures' => $failures,
                        'grace_threshold' => $graceThreshold,
                    ]);

                    return false;
                }
            }

            $server->forceFill([
                'verification_status' => 'expired',
                'scope_ref' => null,
                'metadata' => $meta,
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
