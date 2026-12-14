<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\View;
use Illuminate\Support\Facades\Vite;
use Symfony\Component\HttpFoundation\Response;

/**
 * Baseline HTTP security response headers (docs/design/auth-and-ai-governance.md M-05).
 */
class SecurityHeaders
{
    public function handle(Request $request, Closure $next): Response
    {
        $nonce = base64_encode(random_bytes(16));
        Vite::useCspNonce($nonce);
        $request->attributes->set('csp_nonce', $nonce);
        View::share('cspNonce', $nonce);

        $response = $next($request);

        $response->headers->set('X-Content-Type-Options', 'nosniff', true);
        $response->headers->set('X-Frame-Options', 'DENY', true);
        $response->headers->set('Referrer-Policy', 'strict-origin-when-cross-origin', true);
        // Per-request nonce permits the inline theme-init script without 'unsafe-inline'.
        // NOTE (#60): 'unsafe-eval' is currently site-wide because resources/js/app.js uses the
        // standard Alpine 3 build (inline x-data/@click expressions). Migrating to @alpinejs/csp
        // with Alpine.data(...) will allow removing 'unsafe-eval' completely.
        $response->headers->set(
            'Content-Security-Policy',
            "default-src 'self'; script-src 'self' 'nonce-{$nonce}' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
            true,
        );

        if ($request->isSecure()) {
            $response->headers->set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains', true);
        }

        return $response;
    }
}
