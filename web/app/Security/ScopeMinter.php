<?php

namespace App\Security;

use App\Models\Server;
use App\Models\User;
use App\Support\Audit;
use RuntimeException;

/**
 * Mints and signs per-user Ed25519 scope files from verified Server records (OWN-03, OWN-04, D32).
 *
 * Unverified or expired servers NEVER receive a `net:` alias or `networks` entry: they may only
 * contribute a `fs:` log alias for passive log analysis. Active scanning is therefore refused
 * structurally by the harness before any tool can run (T-10).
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
     * Mint and atomically write the user's Ed25519-signed scope file.
     *
     * @return string absolute path to the signed scope file
     */
    public function mintForUser(User $user): string
    {
        $privateKey = (string) config('agent.harness.private_key');
        if ($privateKey === '' || ! is_file($privateKey)) {
            throw new RuntimeException('Ed25519 scope signing key is not configured or missing (OWN-03).');
        }

        $servers = Server::whereBelongsTo($user)->orderBy('alias')->get();

        $networks = [];
        $filesystem = [];
        $aliases = [];
        $verifiedIds = [];
        $earliestExpiry = now()->utc()->addDays((int) config('agent.ownership.reverify_days', 30));

        foreach ($servers as $server) {
            $meta = is_array($server->metadata) ? $server->metadata : [];

            // Passive log analysis path is allowed even for unverified servers (OWN-04).
            $logPath = isset($meta['log_path']) && is_string($meta['log_path']) ? trim($meta['log_path']) : '';
            if ($logPath !== '' && ! str_contains($logPath, '..')) {
                if (! in_array($logPath, $filesystem, true)) {
                    $filesystem[] = $logPath;
                }
                $logAlias = isset($meta['log_alias']) && is_string($meta['log_alias']) && preg_match('/^[A-Za-z0-9._-]{1,64}$/', $meta['log_alias'])
                    ? $meta['log_alias']
                    : $server->alias.'-logs';
                $aliases[$logAlias] = 'fs:'.$logPath;
            }

            if (! $server->isCurrentlyVerified()) {
                continue;
            }

            $ip = $this->resolveTargetIp($server);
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
        ]);

        return $path;
    }

    private function resolveTargetIp(Server $server): ?string
    {
        $address = trim($server->address);
        if (filter_var($address, FILTER_VALIDATE_IP) !== false) {
            return $address;
        }
        $meta = is_array($server->metadata) ? $server->metadata : [];
        if (isset($meta['ip']) && is_string($meta['ip']) && filter_var(trim($meta['ip']), FILTER_VALIDATE_IP) !== false) {
            return trim($meta['ip']);
        }

        return null;
    }
}
