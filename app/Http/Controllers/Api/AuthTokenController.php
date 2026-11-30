<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use App\Http\Requests\Api\LoginRequest;
use App\Models\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Support\Facades\Auth;

class AuthTokenController extends Controller
{
    /**
     * Exchange credentials for a Sanctum token. The plain text is shown only in this response;
     * the database keeps its hash.
     */
    public function store(LoginRequest $request): JsonResponse
    {
        $provider = Auth::guard('web')->getProvider();
        /** @var User|null $user */
        $user = $provider->retrieveByCredentials($request->only('email'));

        if ($user === null || ! $provider->validateCredentials($user, $request->only('password'))) {
            return response()->json(['status' => 'error', 'message' => __('auth.failed')], 401);
        }

        return response()->json([
            'status' => 'success',
            'data' => [
                'token' => $user->createToken('api')->plainTextToken,
                'token_type' => 'Bearer',
            ],
        ]);
    }
}
