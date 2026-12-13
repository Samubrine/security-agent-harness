<?php

namespace App\Http\Controllers;

use App\Models\IngestToken;
use App\Models\SecurityAlert;
use App\Models\Server;
use App\Security\ScopeMinter;
use App\Security\ServerOwnershipVerifier;
use App\Support\Audit;
use App\Support\ServerCandidates;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;
use Illuminate\View\View;

/**
 * Server dan log (design.md §5): the owner's registered servers, whether each is proven theirs,
 * and whether its logs are arriving. Adding a server follows the team's POST /api/v1/servers rules
 * (password confirmation, address checked against its kind). Hubungkan log (connect) builds the
 * collector config in the browser and issues tokens through the team's /api/v1/servers/{id}/tokens.
 */
class ServerController extends Controller
{
    public function index(Request $request): View
    {
        $user = $request->user();
        $servers = Server::whereBelongsTo($user)->orderBy('name')->get();
        $tokens = IngestToken::where('user_id', $user->id)->whereNull('revoked_at')->get()->groupBy('server_id');
        $since = now()->subDays(7);
        $alerts = SecurityAlert::whereBelongsTo($user)->where('detected_at', '>=', $since)->get();

        $rows = $servers->map(function (Server $s) use ($tokens, $alerts) {
            $own = $tokens->get($s->id, collect());

            return [
                'server' => $s,
                'tokens' => $own->count(),
                'lastLog' => $own->max('last_used_at'),
                'alerts' => $alerts->filter(fn (SecurityAlert $a) => $a->server_id === $s->id || ($a->server_id === null && $a->host_alias === $s->alias))->count(),
            ];
        });

        $activeTokens = $tokens->flatten();

        return view('servers.index', [
            'rows' => $rows,
            'totals' => [
                'servers' => $servers->count(),
                'verified' => $servers->where('verification_status', 'verified')->count(),
                'waiting' => $servers->where('verification_status', '!=', 'verified')->count(),
                'firstWaiting' => $servers->firstWhere('verification_status', '!=', 'verified')?->alias,
                'sources' => $activeTokens->count(),
                'sourcesRecent' => $activeTokens->filter(fn (IngestToken $t) => $t->last_used_at?->gte(now()->subDay()))->count(),
            ],
            'candidates' => ServerCandidates::for($user, $request->ip()),
        ]);
    }

    /**
     * Register a server for the signed-in owner under the same rules as the team's
     * POST /api/v1/servers: the password is confirmed (AUTHN-07), a private/loopback address or
     * container name becomes docker_local and a public IP or domain external (SSRF guard), and it
     * starts unverified with an owner statement (OWN-04): logs are analysed, nothing is scanned.
     * Next stop is Hubungkan log for that server.
     */
    public function store(Request $request): RedirectResponse
    {
        $user = $request->user();
        $data = $request->validate([
            'alias' => ['required', 'string', 'regex:/^(?!\d+$)[A-Za-z0-9._-]{1,64}$/',
                Rule::unique('servers', 'alias')->where('user_id', $user->id)],
            'address' => ['required', 'string', 'max:255', 'regex:/^[A-Za-z0-9.:\-\[\]]+$/'],
            'current_password' => ['required', 'string'],
        ], [
            'alias.required' => 'Tulis nama servernya.',
            'alias.regex' => 'Nama server hanya boleh huruf, angka, titik, strip, dan garis bawah, dan tidak boleh angka saja.',
            'alias.unique' => 'Kamu sudah punya server dengan nama itu. Pakai nama lain.',
            'address.required' => 'Tulis alamat IP atau domainnya.',
            'address.regex' => 'Alamat harus berupa IP atau nama domain, tanpa http:// atau garis miring.',
            'current_password.required' => 'Tulis passwordmu untuk memastikan ini kamu.',
        ]);

        if (! Hash::check($data['current_password'], $user->password)) {
            throw ValidationException::withMessages(['current_password' => 'Password salah.']);
        }

        $kind = self::kindFor($data['address']);
        if ($kind === null) {
            throw ValidationException::withMessages(['address' => 'Alamat ini tidak bisa dipakai. Pakai IP publik atau domain, atau IP jaringan lokal seperti 192.168.x.x atau 10.x.x.x.']);
        }

        ScopeMinter::ensureUserLogRoot($user->id);
        $server = Server::create([
            'user_id' => $user->id,
            'name' => $data['alias'],
            'alias' => $data['alias'],
            'address' => $data['address'],
            'kind' => $kind,
            'verification_status' => 'unverified',
            'verification_method' => 'owner_statement',
        ]);
        Audit::record('server.registered', $user->id, 'user', $server, ['alias' => $server->alias, 'kind' => $kind, 'verified' => false]);

        return redirect()->route('servers.connect', $server)
            ->with('status', "Server {$server->alias} terdaftar. Sekarang hubungkan log-nya.");
    }

    /**
     * Hubungkan log: pick the log, issue a token, copy the collector config, watch it arrive.
     * Everything secret happens in the browser against the team's token API; this page only
     * carries what the snippets need.
     */
    public function connect(Request $request, Server $server): View
    {
        abort_unless($request->user()->can('view', $server), 404);

        $tokens = $server->ingestTokens()->latest('id')->get();

        return view('servers.connect', [
            'server' => $server,
            'setup' => [
                'serverId' => $server->id,
                'alias' => $server->alias,
                'email' => $request->user()->email,
                'envSuffix' => self::envSuffix($server->alias),
                'ingestUrl' => route('api.v1.alerts.ingest'),
                'tokensUrl' => route('api.v1.servers.tokens.index', $server->id),
                'tokens' => $tokens->map(fn (IngestToken $t) => [
                    'id' => $t->id,
                    'name' => $t->name,
                    'token_prefix' => $t->token_prefix,
                    'active' => $t->isActive(),
                    'last_used_at' => $t->last_used_at?->toIso8601String(),
                    'created_at' => $t->created_at?->toIso8601String(),
                ])->values(),
            ],
        ]);
    }

    /**
     * Verifikasi for an external server: the token the owner puts at
     * https://{address}/.well-known/aegis-verify.txt (OWN-02). A still-valid token is reused so
     * reopening the dialog does not invalidate a file the owner already uploaded. Checking it is
     * the team's POST /api/v1/servers/{id}/verify; local/Docker servers verify with the password there.
     */
    public function challenge(Request $request, Server $server, ServerOwnershipVerifier $verifier): JsonResponse
    {
        abort_unless($request->user()->can('update', $server), 404);
        abort_if($server->kind !== 'external', 422, 'Server lokal diverifikasi dengan password, bukan file token.');

        $valid = $server->verification_token
            && ($server->verification_token_expires_at === null || $server->verification_token_expires_at->isFuture());
        $token = $valid ? $server->verification_token : $verifier->issueChallenge($server->refresh());

        return response()->json([
            'token' => $token,
            'url' => 'https://'.$server->address.ServerOwnershipVerifier::WELL_KNOWN_PATH,
            'expires_at' => $server->fresh()->verification_token_expires_at?->toIso8601String(),
        ])->header('Cache-Control', 'no-store, private');
    }

    /** docker_local for private/loopback addresses and container names, external for public ones, else null. */
    public static function kindFor(string $address): ?string
    {
        return match (true) {
            ServerOwnershipVerifier::isLocalOrDockerAddress($address) => 'docker_local',
            ServerOwnershipVerifier::isAllowedExternalAddress($address) => 'external',
            default => null,
        };
    }

    /** The collector's env var suffix for an alias (harness/src/harness/siem/config.py server_env). */
    public static function envSuffix(string $alias): string
    {
        return preg_replace('/[^A-Z0-9]/', '_', Str::upper($alias));
    }

    /** Ownership badge: level for x-badge, and the words. */
    public static function ownership(Server $server): array
    {
        return match ($server->verification_status) {
            'verified' => ['aman', 'Terverifikasi'],
            'pending' => ['sedang', 'Menunggu bukti'],
            'expired' => ['sedang', 'Perlu verifikasi ulang'],
            default => $server->verification_method === 'owner_statement'
                ? ['rendah', 'Pernyataan pemilik']
                : ['rendah', 'Belum diverifikasi'],
        };
    }
}
