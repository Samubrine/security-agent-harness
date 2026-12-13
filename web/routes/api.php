<?php

use App\Http\Controllers\Api\AlertIngestController;
use App\Http\Controllers\Api\ServerController;
use Illuminate\Support\Facades\Route;

/*
|--------------------------------------------------------------------------
| AEGIS alert API (v1)
|--------------------------------------------------------------------------
|
| Frozen route surface for the three-layer pipeline (docs/design/10-three-layer-ai-pipeline.md).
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
    Route::post('ingest', [AlertIngestController::class, 'ingest'])
        ->middleware('throttle:ingest')
        ->name('ingest');

    // Alert feed and detail, isolated per user_id (AUTHZ-01..04).
    Route::middleware(['web', 'auth', 'verified'])->group(function () {
        Route::get('/', [AlertIngestController::class, 'index'])->name('index');
        Route::get('{alert_id}', [AlertIngestController::class, 'show'])->name('show');
    });

    // Owner approval/decline of a pending Layer 3 action, SHA-256 bound (APR-01..05).
    Route::post('{alert_id}/actions/{action_id}/resolve', $notImplemented('#14'))->name('actions.resolve');
});

Route::prefix('v1/servers')->name('api.v1.servers.')->middleware(['web', 'auth', 'verified'])->group(function () {
    Route::get('/', [ServerController::class, 'index'])->name('index');
    Route::post('/', [ServerController::class, 'store'])->middleware('throttle:30,1')->name('store');
    Route::post('{serverId}/verify', [ServerController::class, 'verify'])->whereNumber('serverId')->middleware('throttle:30,1')->name('verify');
});
