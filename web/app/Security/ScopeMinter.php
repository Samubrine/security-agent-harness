<?php

namespace App\Security;

use App\Models\Server;
use App\Models\User;
use App\Support\Audit;
use Illuminate\Support\Facades\Cache;
use RuntimeException;

/**
 * Mints and signs per-user Ed25519 scope files from verified Server records (OWN-03, OWN-04, D32).
 *
 * Unverified or expired servers NEVER receive a `net:` alias or `networks` entry: they may only
 * contribute a `fs:` log alias strictly inside `agent.ownership.allowed_log_roots` for passive
 * log analysis. Active scanning is therefore refused structurally by the harness (T-10).
 */
final class ScopeMinter
{
    public function __construct(private readonly Ed25519ScopeSigner $signer) {}

    public function scopePathForUser(User $user): string
    {
        $dir = (string) config('agent.harness.user_scopes_dir', storage_path('app/harness-scopes'));

        return rtrim($dir, DIRECTORY_SEPARATOR).DIRECTORY_SEPARATOR."user-{$user->id}.signed.json";
    }

    /**
     * Ensure and return the user's dedicated log partition under the primary allowed log root (Issue #47).
     */
    public static function ensureUserLogRoot(int $userId): ?string
    {
        $roots = config('agent.ownership.allowed_log_roots', [storage_path('app/server-logs')]);
        if (! is_array($roots) || $roots === []) {
            return null;
        }
        $primary = trim((string) $roots[0]);
        if ($primary === '') {
            return null;
        }
        $partition = rtrim($primary, DIRECTORY_SEPARATOR).DIRECTORY_SEPARATOR."user-{$userId}";
        if (! is_dir($partition)) {
            @mkdir($partition, 0770, true);
        }

        return realpath($partition) ?: null;
    }

    /**
     * Validate that `$logPath` resolves strictly inside an allowed app-owned log root — and when
     * `$userId` is provided, strictly inside that user's own `user-{id}` partition (Issue #47).
     */
    public static function resolveAllowedLogPath(string $logPath, ?int $userId = null): ?string
    {
        $trimmed = trim($logPath);
        if ($trimmed === '' || str_contains($trimmed, '..') || str_contains($trimmed, "\0")) {
            return null;
        }

        $resolved = realpath($trimmed);
        if ($resolved === false) {
            return null;
        }
        $normTarget = str_replace('\\', '/', $resolved);

        $roots = config('agent.ownership.allowed_log_roots', [storage_path('app/server-logs')]);
        if (! is_array($roots)) {
            return null;
        }

        $allowed = false;
        foreach ($roots as $root) {
            if (! is_string($root) || trim($root) === '') {
                continue;
            }
            $base = $userId !== null
                ? rtrim($root, DIRECTORY_SEPARATOR).DIRECTORY_SEPARATOR."user-{$userId}"
                : $root;
            $resolvedRoot = realpath($base);
            if ($resolvedRoot === false) {
                continue;
            }
            $normRoot = rtrim(str_replace('\\', '/', $resolvedRoot), '/');
            $matches = PHP_OS_FAMILY === 'Windows'
                ? (strtolower($normTarget) === strtolower($normRoot) || str_starts_with(strtolower($normTarget), strtolower($normRoot).'/'))
                : ($normTarget === $normRoot || str_starts_with($normTarget, $normRoot.'/'));

            if ($matches) {
                $allowed = true;
                break;
            }
        }

        return $allowed ? $resolved : null;
    }

    /**
     * Mint and atomically write the user's Ed25519-signed scope file under a per-user lock.
     *
     * @return string absolute path to the signed scope file
     */
    public function mintForUser(User $user): string
    {
        return Cache::lock("scope-mint:user-{$user->id}", 15)->block(10, fn () => $this->doMintForUser($user));
    }

    private function doMintForUser(User $user): string
    {
        $privateKey = (string) config('agent.harness.private_key');
        if ($privateKey === '' || ! is_file($privateKey)) {
            throw new RuntimeException('Ed25519 scope signing key is not configured or missing (OWN-03).');
        }

        $servers = Server::whereBelongsTo($user)->orderBy('alias')->get();

        // Reserve all server aliases upfront so no server's log_alias can overwrite another server's alias.
        $reservedAliases = [];
        foreach ($servers as $s) {
            $reservedAliases[$s->alias] = true;
        }

        $networks = [];
        $filesystem = [];
        $aliases = [];
        $verifiedIds = [];
        $targetIps = [];
        $earliestExpiry = now()->utc()->addDays((int) config('agent.ownership.reverify_days', 30));

        foreach ($servers as $server) {
            $meta = is_array($server->metadata) ? $server->metadata : [];

            // Passive log analysis path is allowed only inside this user's partitioned log root (OWN-04, #47).
            $rawLogPath = isset($meta['log_path']) && is_string($meta['log_path']) ? trim($meta['log_path']) : '';
            $allowedLogPath = $rawLogPath !== '' ? self::resolveAllowedLogPath($rawLogPath, $user->id) : null;
            if ($allowedLogPath !== null) {
                $candidateLogAlias = isset($meta['log_alias']) && is_string($meta['log_alias'])
                    && ! ctype_digit($meta['log_alias'])
                    && preg_match('/^[A-Za-z0-9._-]{1,64}$/', $meta['log_alias'])
                    ? $meta['log_alias']
                    : $server->alias.'-logs';

                // Never overwrite a reserved server alias or another server's log alias.
                if (! isset($reservedAliases[$candidateLogAlias]) && ! isset($aliases[$candidateLogAlias])) {
                    if (! in_array($allowedLogPath, $filesystem, true)) {
                        $filesystem[] = $allowedLogPath;
                    }
                    $aliases[$candidateLogAlias] = 'fs:'.$allowedLogPath;
                }
            }

            if (! $server->isCurrentlyVerified()) {
                continue;
            }

            if (ctype_digit($server->alias)) {
                continue;
            }

            $ip = $this->resolveVerifiedTargetIp($server);
            if ($ip === null) {
                continue;
            }

            $prefix = filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) ? 128 : 32;
            $networkEntry = [
                'cidr' => "{$ip}/{$prefix}",
                'include' => [$ip],
            ];

            if (isset($meta['ports']) && is_array($meta['ports']) && $meta['ports'] !== []) {
                $ports = array_values(array_unique(array_filter(
                    array_map('intval', $meta['ports']),
                    fn (int $p) => $p >= 1 && $p <= 65535,
                )));
                sort($ports);
                if ($ports !== []) {
                    $networkEntry['ports'] = $ports;
                }
            }

            $networks[] = $networkEntry;
            $aliases[$server->alias] = 'net:'.$ip;
            $verifiedIds[] = $server->id;
            $targetIps[$server->alias] = $ip;

            if ($server->reverify_due_at !== null && $server->reverify_due_at->isFuture() && $server->reverify_due_at->lt($earliestExpiry)) {
                $earliestExpiry = $server->reverify_due_at->copy()->utc();
            }
        }

        $now = now()->utc();
        $scope = [
            'scope_id' => sprintf('user-%d-%s', $user->id, $now->format('Ymd\THis')),
            'authorized_by' => $user->email,
            'networks' => $networks,
            'filesystem' => $filesystem,
            'aliases' => $aliases,
            'window' => [
                'from' => $now->copy()->subMinutes(5)->format('Y-m-d\TH:i:s\Z'),
                'to' => $earliestExpiry->format('Y-m-d\TH:i:s\Z'),
            ],
            'dry_run' => false,
            'notes' => 'Auto-minted by AEGIS ownership verification (OWN-03).',
        ];

        $signed = $this->signer->signScope($scope, $privateKey);

        $path = $this->scopePathForUser($user);
        $dir = dirname($path);
        if (! is_dir($dir)) {
            mkdir($dir, 0770, true);
        }

        $tmp = $path.'.tmp.'.bin2hex(random_bytes(4));
        $encoded = json_encode($signed, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)."\n";
        file_put_contents($tmp, $encoded);
        rename($tmp, $path);

        // Stamp scope_ref on currently verified servers; clear it on unverified/expired ones.
        Server::whereBelongsTo($user)->whereIn('id', $verifiedIds)->update(['scope_ref' => $path]);
        Server::whereBelongsTo($user)->whereNotIn('id', $verifiedIds)->update(['scope_ref' => null]);

        Audit::record('scope.minted', $user->id, 'system', null, [
            'scope_id' => $signed['scope_id'],
            'verified_servers' => count($verifiedIds),
            'aliases' => array_keys($aliases),
            'target_ips' => $targetIps,
        ]);

        return $path;
    }

    /**
     * Resolve ONLY the server-side verified IP (never user-supplied `metadata.ip`), re-checking
     * the IP classification against `$server->kind`.
     */
    private function resolveVerifiedTargetIp(Server $server): ?string
    {
        $meta = is_array($server->metadata) ? $server->metadata : [];
        $candidate = null;

        if (isset($meta['verified_ip']) && is_string($meta['verified_ip']) && filter_var(trim($meta['verified_ip']), FILTER_VALIDATE_IP) !== false) {
            $candidate = trim($meta['verified_ip']);
        } else {
            [$host] = ServerOwnershipVerifier::splitHostPort(trim($server->address), 443);
            if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
                $candidate = $host;
            }
        }

        if ($candidate === null) {
            return null;
        }

        return $server->kind === 'docker_local'
            ? (ServerOwnershipVerifier::isSafeLocalOrDockerIp($candidate) ? $candidate : null)
            : (ServerOwnershipVerifier::isPublicIp($candidate) ? $candidate : null);
    }
}
