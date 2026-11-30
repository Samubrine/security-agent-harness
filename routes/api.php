<?php

use App\Http\Controllers\Api\AuthTokenController;
use App\Http\Controllers\Api\ChatAiController;
use Illuminate\Support\Facades\Route;

// Pertemuan 11: Secure LLM Chat API Hub.
Route::post('/login', [AuthTokenController::class, 'store'])->middleware('throttle:6,1')->name('api.login');

Route::middleware(['auth:sanctum', 'throttle:30,1'])->group(function () {
    Route::post('/chat-ai', [ChatAiController::class, 'store'])->name('api.chat-ai');
    Route::post('/chat-ai/stream', [ChatAiController::class, 'stream'])->name('api.chat-ai.stream');
});
