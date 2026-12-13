<?php

use App\Http\Controllers\Api\ActionApprovalController;
use App\Http\Controllers\Api\AlertIngestController;
use App\Http\Controllers\Api\AuditLogController;
use App\Http\Controllers\Api\IngestTokenController;
use App\Http\Controllers\Api\ServerController;
use Illuminate\Support\Facades\Route;

/*
|--------------------------------------------------------------------------
| AEGIS alert & server API (v1)
|--------------------------------------------------------------------------
|
| Frozen route surface for the three-layer pipeline (docs/design/10-three-layer-ai-pipeline.md).
| Payload contracts: docs/contracts/siem_alert_v1.schema.json (ingest) and
| docs/contracts/investigation_result_v1.schema.json (reads).
|
*/

Route::prefix('v1/alerts')->name('api.v1.alerts.')->group(function () {
    // Layer 1 -> Laravel. Per-server Bearer token + X-AEGIS-Timestamp + X-AEGIS-Signature (ING-01..07).
    Route::post('ingest', [AlertIngestController::class, 'ingest'])
        ->middleware('throttle:ingest')
        ->name('ingest');

    // Alert feed, detail, and Owner approval/decline — isolated per user_id (AUTHZ-01..04, APR-01..05).
    Route::middleware(['web', 'auth', 'verified'])->group(function () {
        Route::get('/', [AlertIngestController::class, 'index'])->name('index');
        Route::get('{alert_id}', [AlertIngestController::class, 'show'])->name('show');
        Route::post('{alert_id}/actions/{action_id}/resolve', [ActionApprovalController::class, 'resolve'])
            ->middleware('throttle:6,1,action-resolve')
            ->name('actions.resolve');
    });
});

Route::prefix('v1/servers')->name('api.v1.servers.')->middleware(['web', 'auth', 'verified'])->group(function () {
    Route::get('/', [ServerController::class, 'index'])->name('index');
    Route::post('/', [ServerController::class, 'store'])->middleware('throttle:10,1,server-store')->name('store');
    Route::post('{serverId}/verify', [ServerController::class, 'verify'])->whereNumber('serverId')->middleware('throttle:10,1,server-verify')->name('verify');

    Route::get('{serverId}/tokens', [IngestTokenController::class, 'index'])->whereNumber('serverId')->name('tokens.index');
    Route::post('{serverId}/tokens', [IngestTokenController::class, 'store'])->whereNumber('serverId')->middleware('throttle:6,1,token-store')->name('tokens.store');
    Route::delete('{serverId}/tokens/{tokenId}', [IngestTokenController::class, 'destroy'])
        ->whereNumber(['serverId', 'tokenId'])
        ->middleware('throttle:6,1,token-destroy')
        ->name('tokens.destroy');
});

Route::middleware(['web', 'auth', 'verified'])->group(function () {
    Route::get('v1/audit-logs', [AuditLogController::class, 'index'])->name('api.v1.audit-logs.index');
});
