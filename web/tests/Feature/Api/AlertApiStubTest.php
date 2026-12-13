<?php

namespace Tests\Feature\Api;

use Illuminate\Support\Facades\Route;
use Tests\TestCase;

class AlertApiStubTest extends TestCase
{
    public function test_alert_and_server_api_routes_are_registered_and_protected(): void
    {
        $this->assertTrue(Route::has('api.v1.alerts.ingest'));
        $this->assertTrue(Route::has('api.v1.alerts.index'));
        $this->assertTrue(Route::has('api.v1.alerts.show'));
        $this->assertTrue(Route::has('api.v1.alerts.actions.resolve'));
        $this->assertTrue(Route::has('api.v1.servers.index'));
        $this->assertTrue(Route::has('api.v1.servers.store'));
        $this->assertTrue(Route::has('api.v1.servers.verify'));

        // Unauthenticated resolve is rejected with 401 (all alert routes are now implemented).
        $this->postJson('/api/v1/alerts/alert-123/actions/act-1/resolve', [])
            ->assertUnauthorized();
    }
}
