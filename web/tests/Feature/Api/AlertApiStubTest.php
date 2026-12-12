<?php

namespace Tests\Feature\Api;

use Illuminate\Support\Facades\Route;
use Tests\TestCase;

class AlertApiStubTest extends TestCase
{
    public function test_alert_api_routes_are_registered_and_remaining_stubs_return_501(): void
    {
        $this->assertTrue(Route::has('api.v1.alerts.ingest'));
        $this->assertTrue(Route::has('api.v1.alerts.index'));
        $this->assertTrue(Route::has('api.v1.alerts.show'));
        $this->assertTrue(Route::has('api.v1.alerts.actions.resolve'));

        // Issue #14 (Layer 3 Owner approval resolve) remains a 501 stub until implemented.
        $this->postJson('/api/v1/alerts/alert-123/actions/act-1/resolve', [])
            ->assertStatus(501)
            ->assertJsonPath('error', 'not_implemented');
    }
}
