<?php

use Illuminate\Support\Facades\Route;

/*
|--------------------------------------------------------------------------
| AEGIS alert API (v1) — stubs
|--------------------------------------------------------------------------
|
| Frozen route surface for the three-layer pipeline (docs/design/10-three-layer-ai-pipeline.md),
| landed on the base branch so feature branches fill in handlers instead of colliding on this
| file (issue #7). Every route answers 501 until its owning issue replaces the stub.
|
| Payload contracts: docs/contracts/siem_alert_v1.schema.json (ingest) and
| docs/contracts/investigation_result_v1.schema.json (reads).
|
*/

$notImplemented = fn (string $issue) => fn () => response()->json([
    'error' => 'not_implemented',
    'message' => "This endpoint is a stub; see issue {$issue}.",
], 501);

Route::prefix('v1/alerts')->name('api.v1.alerts.')->group(function () use ($notImplemented) {
    // Layer 1 -> Laravel. Per-server Bearer token + X-AEGIS-Timestamp + X-AEGIS-Signature (ING-01..07).
    Route::post('ingest', $notImplemented('#9'))->name('ingest');

    // Alert feed and detail, isolated per user_id (AUTHZ-01..04).
    Route::get('/', $notImplemented('#12'))->name('index');
    Route::get('{alert_id}', $notImplemented('#12'))->name('show');

    // Owner approval/decline of a pending Layer 3 action, SHA-256 bound (APR-01..05).
    Route::post('{alert_id}/actions/{action_id}/resolve', $notImplemented('#14'))->name('actions.resolve');
});
