<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use App\Models\IngestToken;
use App\Models\Server;
use App\Support\Audit;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Hash;

/**
 * Per-server ingest token management API (ING-01, ING-07, AUTHN-07, AUTHZ-01..04, UI-05).
 */
class IngestTokenController extends Controller
{
    public function index(Request $request, int $serverId): JsonResponse
    {
        $server = Server::find($serverId);
        if ($server === null || ! Gate::forUser($request->user())->allows('view', $server)) {
            abort(404);
        }

        $tokens = $server->ingestTokens()
            ->latest('id')
            ->get()
            ->map(fn (IngestToken $t) => [
                'id' => $t->id,
                'name' => $t->name,
                'token_prefix' => $t->token_prefix,
                'active' => $t->isActive(),
                'last_used_at' => $t->last_used_at?->toIso8601String(),
                'revoked_at' => $t->revoked_at?->toIso8601String(),
                'created_at' => $t->created_at?->toIso8601String(),
            ])
            ->values();

        return response()->json(['data' => $tokens]);
    }

    /**
     * Issue a new Bearer token + HMAC signing secret for a server (displayed once per UI-05).
     */
    public function store(Request $request, int $serverId): JsonResponse
    {
        $user = $request->user();
        $server = Server::find($serverId);
        if ($server === null || ! Gate::forUser($user)->allows('update', $server)) {
            abort(404);
        }

        $validated = $request->validate([
            'name' => ['nullable', 'string', 'max:120'],
            'current_password' => ['required', 'string'],
        ]);

        if (! Hash::check($validated['current_password'], $user->password)) {
            return response()->json(['message' => 'Password confirmation failed (AUTHN-07).'], 422);
        }

        $name = trim((string) ($validated['name'] ?? '')) ?: 'default';
        [$model, $plaintextToken, $plaintextSecret] = IngestToken::issue($server, $name);

        Audit::record('ingest_token.issued', $user->id, 'user', $model, [
            'server_id' => $server->id,
            'alias' => $server->alias,
            'name' => $name,
        ]);

        return response()->json([
            'id' => $model->id,
            'server_id' => $server->id,
            'alias' => $server->alias,
            'name' => $model->name,
            'token_prefix' => $model->token_prefix,
            // Shown once at creation and never retrievable again (ING-01, UI-05).
            'token' => $plaintextToken,
            'hmac_secret' => $plaintextSecret,
            'created_at' => $model->created_at?->toIso8601String(),
        ], 201)
            ->header('Cache-Control', 'no-store, private')
            ->header('Pragma', 'no-cache');
    }

    /**
     * Revoke an ingest token belonging to the Owner's server (ING-07, AUTHN-07).
     */
    public function destroy(Request $request, int $serverId, int $tokenId): JsonResponse
    {
        $user = $request->user();
        $server = Server::find($serverId);
        if ($server === null || ! Gate::forUser($user)->allows('update', $server)) {
            abort(404);
        }
        $token = $server->ingestTokens()->findOrFail($tokenId);

        $validated = $request->validate([
            'current_password' => ['required', 'string'],
        ]);

        if (! Hash::check($validated['current_password'], $user->password)) {
            return response()->json(['message' => 'Password confirmation failed (AUTHN-07).'], 422);
        }

        $token->revoke();

        Audit::record('ingest_token.revoked', $user->id, 'user', $token, [
            'server_id' => $server->id,
            'alias' => $server->alias,
        ]);

        return response()->json([
            'id' => $token->id,
            'revoked_at' => $token->revoked_at?->toIso8601String(),
        ]);
    }
}
