<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Who owns each harness run directory (AUTHZ-01..04, D33). Run folders are shared on disk, so
 * ownership is recorded here when a run starts and checked whenever a run is read.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::create('investigation_runs', function (Blueprint $table) {
            $table->id();
            $table->string('run_id', 80)->unique();
            $table->foreignId('user_id')->constrained('users')->cascadeOnDelete();
            $table->string('source', 32); // workspace | agent_chat | alert_pipeline
            $table->timestamps();

            $table->index(['user_id', 'created_at']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('investigation_runs');
    }
};
