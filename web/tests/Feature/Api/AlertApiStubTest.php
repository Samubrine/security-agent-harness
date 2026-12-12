<?php

namespace Tests\Feature\Api;

use Tests\TestCase;

class AlertApiStubTest extends TestCase
{
    public function test_alert_api_routes_are_registered_as_501_stubs(): void
    {
        $this->postJson('/api/v1/alerts/ingest', [])->assertStatus(501)->assertJsonPath('error', 'not_implemented');
        $this->getJson('/api/v1/alerts')->assertStatus(501);
        $this->getJson('/api/v1/alerts/alert-123')->assertStatus(501);
        $this->postJson('/api/v1/alerts/alert-123/actions/act-1/resolve', [])->assertStatus(501);
    }
}
