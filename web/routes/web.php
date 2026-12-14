<?php

use App\Http\Controllers\AlertController;
use App\Http\Controllers\ChatSessionController;
use App\Http\Controllers\DashboardController;
use App\Http\Controllers\InvestigationController;
use App\Http\Controllers\LlmSettingsController;
use App\Http\Controllers\ProfileController;
use App\Http\Controllers\ServerController;
use Illuminate\Support\Facades\Route;

// Public landing page.
Route::view('/', 'landing')->name('home');

Route::middleware(['auth', 'verified'])->group(function () {
    // Beranda: where every login lands.
    Route::get('/dashboard', DashboardController::class)->name('dashboard');

    // Daftar alert and Detail kejadian (#12), scoped to the signed-in owner.
    Route::get('/alerts', [AlertController::class, 'index'])->name('alerts.index');
    Route::get('/alerts/{alert}', [AlertController::class, 'show'])->whereNumber('alert')->name('alerts.show');
    Route::post('/alerts/{alert}/resolution', [AlertController::class, 'resolve'])->whereNumber('alert')->name('alerts.resolve');

    // Asisten AI: the agent chat.
    Route::get('/chat', [ChatSessionController::class, 'index'])->name('chat.index');
    Route::post('/chat', [ChatSessionController::class, 'store'])->name('chat.store');
    Route::post('/chat/tanya', [ChatSessionController::class, 'ask'])->name('chat.ask');
    Route::get('/chat/{id}', [ChatSessionController::class, 'show'])->name('chat.show');
    Route::post('/chat/{id}/message', [ChatSessionController::class, 'sendMessage'])->name('chat.message');
    Route::post('/chat/{id}/messages/{message}/resolve', [ChatSessionController::class, 'resolveAction'])->name('chat.resolve');

    // Investigasi: the harness workspace and its JSON records.
    Route::get('/servers', [ServerController::class, 'index'])->name('servers.index');
    Route::post('/servers', [ServerController::class, 'store'])->middleware('throttle:10,1,web-server-store')->name('servers.store');
    Route::get('/servers/{server}/log', [ServerController::class, 'connect'])->whereNumber('server')->name('servers.connect');
    Route::post('/servers/{server}/challenge', [ServerController::class, 'challenge'])->whereNumber('server')->middleware('throttle:10,1,web-server-challenge')->name('servers.challenge');
    Route::get('/investigations', [InvestigationController::class, 'index'])->name('investigations.index');
    Route::post('/investigations', [InvestigationController::class, 'store'])->name('investigations.store');
    Route::get('/investigations/runs', [InvestigationController::class, 'runs'])->name('investigations.runs');
    Route::get('/investigations/runs/{run}', [InvestigationController::class, 'show'])
        ->where('run', 'run-[A-Za-z0-9T-]+')->name('investigations.run');

    Route::get('/profile', [ProfileController::class, 'edit'])->name('profile.edit');
    Route::patch('/profile', [ProfileController::class, 'update'])->name('profile.update');
    Route::delete('/profile', [ProfileController::class, 'destroy'])->name('profile.destroy');
    Route::patch('/profile/llm', [LlmSettingsController::class, 'update'])->middleware('throttle:10,1,web-llm-settings')->name('profile.llm');
});

require __DIR__.'/auth.php';
