<?php

use App\Http\Controllers\Api\AlertIngestController;
use Illuminate\Support\Facades\Route;

// Layer 1 (SIEM) -> Layer 2 ingestion endpoint (ING-01..07; Bearer + HMAC verified in controller/middleware)
Route::post('/v1/alerts/ingest', [AlertIngestController::class, 'ingest'])
    ->middleware('throttle:60,1')
    ->name('api.alerts.ingest');

// Layer 2/3 -> UI alert endpoints (strictly isolated per authenticated user_id per AUTHZ-01..04)
Route::middleware(['web', 'auth', 'verified'])->group(function () {
    Route::get('/v1/alerts', [AlertIngestController::class, 'index'])->name('api.alerts.index');
    Route::get('/v1/alerts/{alertId}', [AlertIngestController::class, 'show'])->name('api.alerts.show');
});
