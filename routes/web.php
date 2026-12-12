<?php

use App\Http\Controllers\ChatSessionController;
use App\Http\Controllers\InvestigationController;
use App\Http\Controllers\ProfileController;
use App\Livewire\Hub\Workspace;
use Illuminate\Support\Facades\Route;

Route::get('/', function () {
    return redirect()->route('chat.index');
});

Route::get('/dashboard', function () {
    return redirect()->route('chat.index');
})->middleware(['auth', 'verified'])->name('dashboard');

// Agentic AI Chat & Relational Management
Route::middleware(['auth', 'verified'])->group(function () {
    Route::get('/chat', [ChatSessionController::class, 'index'])->name('chat.index');
    Route::post('/chat', [ChatSessionController::class, 'store'])->name('chat.store');
    Route::get('/chat/{id}', [ChatSessionController::class, 'show'])->name('chat.show');
    Route::post('/chat/{id}/message', [ChatSessionController::class, 'sendMessage'])->name('chat.message');
    Route::post('/chat/{id}/messages/{message}/resolve', [ChatSessionController::class, 'resolveAction'])->name('chat.resolve');

    // Livewire Pertemuan 12: Soal 1 (Pencarian Mahasiswa Real-Time Tanpa Tombol)
    Route::get('/mahasiswa', fn () => view('mahasiswa.index'))->name('mahasiswa.index');

    // Pertemuan 12: Secure & Reactive AI Chat Hub (Livewire)
    Route::get('/workspace', Workspace::class)->name('workspace');

    // Investigation workspace (the harness dashboard) and its JSON records
    Route::get('/investigations', [InvestigationController::class, 'index'])->name('investigations.index');
    Route::post('/investigations', [InvestigationController::class, 'store'])->name('investigations.store');
    Route::get('/investigations/runs', [InvestigationController::class, 'runs'])->name('investigations.runs');
    Route::get('/investigations/runs/{run}', [InvestigationController::class, 'show'])
        ->where('run', 'run-[A-Za-z0-9T-]+')->name('investigations.run');

    Route::get('/profile', [ProfileController::class, 'edit'])->name('profile.edit');
    Route::patch('/profile', [ProfileController::class, 'update'])->name('profile.update');
    Route::delete('/profile', [ProfileController::class, 'destroy'])->name('profile.destroy');
});

require __DIR__.'/auth.php';
