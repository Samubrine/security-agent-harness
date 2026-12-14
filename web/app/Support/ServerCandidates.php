<?php

namespace App\Support;

use App\Agent\Harness\HarnessException;
use App\Agent\Harness\HarnessRunner;
use App\Http\Controllers\ServerController;
use App\Models\Server;
use App\Models\User;
use Illuminate\Support\Str;

/**
 * Choices for "Tambah server": addresses AEGIS can find by itself, so the owner picks instead of
 * typing. Found locally only: the lab hosts in the signed scope, this computer's own network
 * addresses, and the address the owner is browsing from. Nothing is scanned or contacted.
 */
final class ServerCandidates
{
    public const GROUP_LAB = 'Lab (scope yang ditandatangani)';

    public const GROUP_HOST = 'Komputer tempat AEGIS berjalan';

    public const GROUP_CLIENT = 'Perangkat yang kamu pakai sekarang';

    /**
     * @return list<array{group: string, alias: string, address: string, kind: string, label: string}>
     */
    public static function for(User $user, ?string $clientIp = null): array
    {
        $taken = Server::whereBelongsTo($user)->get(['alias', 'address']);
        $takenAddresses = $taken->pluck('address')->all();
        $takenAliases = $taken->pluck('alias')->all();
        $out = [];
        $add = function (string $group, string $alias, string $address, string $kind, string $label) use (&$out, $takenAddresses) {
            if (in_array($address, $takenAddresses, true) || in_array($address, array_column($out, 'address'), true)) {
                return;
            }
            $out[] = compact('group', 'alias', 'address', 'kind', 'label');
        };

        foreach (self::scopeHosts() as $alias => $ip) {
            $add(self::GROUP_LAB, $alias, $ip, 'docker_local', $alias.' · '.$ip);
        }

        // A valid alias: not digits only and at most 64 characters (ServerController::store).
        $host = rtrim(Str::limit(Str::slug((string) gethostname()), 56, ''), '-');
        if ($host === '' || ctype_digit($host)) {
            $host = 'server-ini';
        }
        $primary = self::primaryAddress();
        $ips = array_values(array_filter(gethostbynamel((string) gethostname()) ?: [], fn ($ip) => ! str_starts_with($ip, '127.')));
        usort($ips, fn ($a, $b) => ($b === $primary) <=> ($a === $primary));
        foreach ($ips as $ip) {
            if (($kind = ServerController::kindFor($ip)) === null) {
                continue; // link-local, CGNAT (e.g. Tailscale) and the like cannot be registered
            }
            $add(self::GROUP_HOST, $host, $ip, $kind, $host.' · '.$ip.($ip === $primary ? ' (jaringan utama)' : ''));
        }

        if ($clientIp && filter_var($clientIp, FILTER_VALIDATE_IP) && ! in_array($clientIp, ['127.0.0.1', '::1'], true)
            && ($kind = ServerController::kindFor($clientIp)) !== null) {
            $add(self::GROUP_CLIENT, 'perangkat-saya', $clientIp, $kind, 'Perangkat ini · '.$clientIp);
        }

        // Suggested aliases must not clash with one the owner already uses.
        foreach ($out as $i => $c) {
            $alias = $c['alias'];
            for ($n = 2; in_array($alias, $takenAliases, true); $n++) {
                $alias = $c['alias'].'-'.$n;
            }
            $out[$i]['alias'] = $alias;
            // Taken from here on, so two addresses of the same host get distinct names.
            $takenAliases[] = $alias;
        }

        return $out;
    }

    /** @return array<string, string> alias => IP of the network hosts in the signed scope */
    private static function scopeHosts(): array
    {
        try {
            $aliases = app(HarnessRunner::class)->scope()->aliases;
        } catch (HarnessException) {
            return [];
        }

        $hosts = [];
        foreach ($aliases as $alias => $target) {
            if (str_starts_with($target, 'net:')) {
                $hosts[$alias] = substr($target, 4);
            }
        }

        return $hosts;
    }

    /**
     * The address of the interface that carries the default route. Connecting a UDP socket only
     * asks the OS which interface it would use; no packet is sent.
     */
    private static function primaryAddress(): ?string
    {
        $socket = @stream_socket_client('udp://192.0.2.1:9', $errno, $errstr, 1);
        if ($socket === false) {
            return null;
        }
        $name = stream_socket_get_name($socket, false);
        fclose($socket);

        return $name ? Str::beforeLast($name, ':') : null;
    }
}
