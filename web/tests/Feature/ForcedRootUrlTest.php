<?php

namespace Tests\Feature;

use App\Providers\AppServiceProvider;
use Illuminate\Support\Facades\URL;
use Tests\TestCase;

/**
 * APP_FORCE_URL: behind a reverse proxy that rewrites Host to its upstream, generated URLs must
 * use the public APP_URL, or the browser blocks assets and form posts as mixed content / CSP.
 */
class ForcedRootUrlTest extends TestCase
{
    protected function tearDown(): void
    {
        URL::forceRootUrl(null);
        URL::forceScheme(null);
        parent::tearDown();
    }

    private function applyFromConfig(): void
    {
        $this->withoutVite();
        $this->app->getProvider(AppServiceProvider::class)->applyForcedRootUrl();
    }

    public function test_urls_follow_the_request_by_default(): void
    {
        config(['app.force_url' => false, 'app.url' => 'https://aegis.example.test']);
        $this->applyFromConfig();

        $this->get('http://10.0.0.5:8000/login')
            ->assertOk()
            ->assertSee('http://10.0.0.5:8000/login', false);
    }

    public function test_forced_url_replaces_the_upstream_host_and_scheme(): void
    {
        config(['app.force_url' => true, 'app.url' => 'https://aegis.example.test/']);
        $this->applyFromConfig();

        $this->get('http://10.0.0.5:8000/login')
            ->assertOk()
            ->assertSee('action="https://aegis.example.test/login"', false)
            ->assertDontSee('http://10.0.0.5:8000', false);

        $this->assertSame('https://aegis.example.test/build/x.css', asset('build/x.css'));
    }
}
