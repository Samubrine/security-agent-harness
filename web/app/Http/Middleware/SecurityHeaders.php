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
        // While `npm run dev` is running (public/hot exists, never in a build), the Vite dev
        // server's origin is allowed too, or its stylesheet, modules and HMR socket are blocked.
        [$dev, $devSocket] = $this->viteDevOrigins();
        $response->headers->set(
            'Content-Security-Policy',
            "default-src 'self'; script-src 'self' 'nonce-{$nonce}' 'unsafe-eval'{$dev}; style-src 'self' 'unsafe-inline'{$dev}; img-src 'self' data:{$dev}; font-src 'self' data:{$dev}; connect-src 'self'{$dev}{$devSocket}; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
            true,
        );

        if ($request->isSecure()) {
            $response->headers->set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains', true);
        }

        return $response;
    }

    /**
     * The Vite dev server's origin (and its websocket) as CSP sources, or empty strings when it
     * is not running. Only the local environment honours it.
     *
     * @return array{0: string, 1: string}
     */
    private function viteDevOrigins(): array
    {
        if (! app()->environment('local') || ! Vite::isRunningHot()) {
            return ['', ''];
        }
        $url = trim((string) @file_get_contents(Vite::hotFile()));
        $parts = parse_url($url);
        if (! is_array($parts) || ! isset($parts['scheme'], $parts['host']) || ! in_array($parts['scheme'], ['http', 'https'], true)) {
            return ['', ''];
        }
        // The hot file is interpolated into a response header: accept only a loopback host and an
        // integer port in range, so nothing else can be smuggled into the policy.
        $host = strtolower($parts['host']);
        if (! in_array($host, ['127.0.0.1', 'localhost', '[::1]'], true)) {
            return ['', ''];
        }
        $port = '';
        if (isset($parts['port'])) {
            $number = (int) $parts['port'];
            if ($number < 1 || $number > 65535) {
                return ['', ''];
            }
            $port = ':'.$number;
        }
        $origin = $parts['scheme'].'://'.$host.$port;
        $socket = ($parts['scheme'] === 'https' ? 'wss' : 'ws').substr($origin, strlen($parts['scheme']));

        return [' '.$origin, ' '.$socket];
    }
}
