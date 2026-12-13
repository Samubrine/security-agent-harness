<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use App\Models\Server;
use App\Security\ScopeMinter;
use App\Security\ServerOwnershipVerifier;
use App\Support\Audit;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Hash;
use Illuminate\Validation\Rule;
use InvalidArgumentException;

/**
 * Authenticated server & Docker container onboarding and ownership verification API (OWN-01..06, AUTHZ-01..04).
 */
class ServerController extends Controller
{
    public function index(Request $request): JsonResponse
    {
        $servers = Server::whereBelongsTo($request->user())
            ->orderBy('alias')
            ->get()
            ->map(fn (Server $s) => [
                'id' => $s->id,
                'name' => $s->name,
                'alias' => $s->alias,
                'address' => $s->address,
                'kind' => $s->kind,
                'verification_status' => $s->verification_status,
                'verification_method' => $s->verification_method,
                'verified_at' => $s->verified_at?->toIso8601String(),
                'reverify_due_at' => $s->reverify_due_at?->toIso8601String(),
                'active_scanning_allowed' => $s->isCurrentlyVerified(),
            ])
            ->values();

        return response()->json(['data' => $servers]);
    }

    /**
     * Register a server or local Docker container (AUTHN-07 password confirmation required).
     */
    public function store(Request $request, ServerOwnershipVerifier $verifier): JsonResponse
    {
        $user = $request->user();

        $validated = $request->validate([
            'name' => ['required', 'string', 'max:120'],
            'alias' => [
                'required',
                'string',
                'regex:/^(?!\d+$)[A-Za-z0-9._-]{1,64}$/',
                Rule::unique('servers', 'alias')->where('user_id', $user->id),
            ],
            'address' => ['required', 'string', 'max:255'],
            'kind' => ['required', 'string', 'in:external,docker_local'],
            'ports' => ['nullable', 'array'],
            'ports.*' => ['integer', 'min:1', 'max:65535'],
            'log_path' => ['nullable', 'string', 'max:255'],
            'log_alias' => ['nullable', 'string', 'regex:/^(?!\d+$)[A-Za-z0-9._-]{1,64}$/'],
            'current_password' => ['required', 'string'],
        ]);

        if (! Hash::check($validated['current_password'], $user->password)) {
            return response()->json(['message' => 'Password confirmation failed (AUTHN-07).'], 422);
        }

        // SSRF & kind/address validation at registration time.
        if ($validated['kind'] === 'external' && ! ServerOwnershipVerifier::isAllowedExternalAddress($validated['address'])) {
            return response()->json(['message' => 'External servers must use a globally routable public IP or public domain name.'], 422);
        }
        if ($validated['kind'] === 'docker_local' && ! ServerOwnershipVerifier::isLocalOrDockerAddress($validated['address'])) {
            return response()->json(['message' => 'Local/Docker servers must use a private RFC1918/loopback IP or local Docker container name.'], 422);
        }

        ScopeMinter::ensureUserLogRoot($user->id);

        $allowedLogPath = null;
        if (! empty($validated['log_path'])) {
            $allowedLogPath = ScopeMinter::resolveAllowedLogPath($validated['log_path'], $user->id);
            if ($allowedLogPath === null) {
                return response()->json(['message' => 'log_path must reside inside your account\'s allowed server log partition.'], 422);
            }
        }

        $metadata = array_filter([
            'ports' => $validated['ports'] ?? null,
            'log_path' => $allowedLogPath,
            'log_alias' => $validated['log_alias'] ?? null,
        ], fn ($v) => $v !== null);

        $server = Server::create([
            'user_id' => $user->id,
            'name' => $validated['name'],
            'alias' => $validated['alias'],
            'address' => $validated['address'],
            'kind' => $validated['kind'],
            'verification_status' => 'unverified',
            'verification_method' => 'owner_statement',
            'metadata' => $metadata ?: null,
        ]);

        Audit::record('server.registered', $user->id, 'user', $server, [
            'alias' => $server->alias,
            'kind' => $server->kind,
            'verified' => false,
        ]);

        $challenge = $verifier->issueChallenge($server);

        return response()->json([
            'id' => $server->id,
            'alias' => $server->alias,
            'kind' => $server->kind,
            'verification_status' => $server->fresh()->verification_status,
            'verification_token' => $challenge,
            'well_known_url' => ($server->kind === 'external' ? 'https://' : 'http://')
                .$server->address.ServerOwnershipVerifier::WELL_KNOWN_PATH,
        ], 201);
    }

    /**
     * Verify ownership of a server (OWN-02 HTTPS or OWN-06 local/Docker) and auto-mint Ed25519 scope (OWN-03).
     */
    public function verify(Request $request, int $serverId, ServerOwnershipVerifier $verifier): JsonResponse
    {
        $user = $request->user();
        // AUTHZ-02 / AUTHZ-04: enforce ServerPolicy::update and return 404 for another user's server.
        $server = Server::find($serverId);
        if ($server === null || ! Gate::forUser($user)->allows('update', $server)) {
            abort(404);
        }

        if ($server->kind === 'docker_local') {
            $validated = $request->validate([
                'use_http_challenge' => ['nullable', 'boolean'],
                'current_password' => ['nullable', 'string'],
            ]);

            $useHttp = (bool) ($validated['use_http_challenge'] ?? false);
            $passwordConfirmed = isset($validated['current_password'])
                && Hash::check($validated['current_password'], $user->password);

            if (! $useHttp && ! $passwordConfirmed) {
                return response()->json(['message' => 'Owner password confirmation is required for local/Docker consent (OWN-06).'], 422);
            }

            try {
                $ok = $verifier->verifyLocalDocker($server, $passwordConfirmed, $useHttp);
            } catch (InvalidArgumentException $e) {
                return response()->json(['message' => $e->getMessage()], 422);
            }
        } else {
            $ok = $verifier->verifyExternal($server);
        }

        $server->refresh();
        if (! $ok) {
            return response()->json([
                'message' => 'Server ownership verification failed.',
                'verification_status' => $server->verification_status,
            ], 422);
        }

        return response()->json([
            'id' => $server->id,
            'alias' => $server->alias,
            'verification_status' => $server->verification_status,
            'verification_method' => $server->verification_method,
            'verified_at' => $server->verified_at?->toIso8601String(),
            'reverify_due_at' => $server->reverify_due_at?->toIso8601String(),
            'scope_minted' => $server->scope_ref !== null,
        ]);
    }
}
