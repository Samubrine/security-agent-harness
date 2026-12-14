import { defineConfig } from 'vite';
import laravel from 'laravel-vite-plugin';

export default defineConfig({
    // IPv4 on purpose: "localhost" can resolve to [::1], and a Content-Security-Policy cannot
    // name an IPv6 host, so the dev server's styles and modules would be blocked
    // (App\Http\Middleware\SecurityHeaders allows this origin while `npm run dev` runs).
    server: { host: '127.0.0.1' },
    plugins: [
        laravel({
            input: ['resources/css/ui.css', 'resources/js/app.js', 'resources/js/workspace.js'],
            refresh: true,
        }),
    ],
});
