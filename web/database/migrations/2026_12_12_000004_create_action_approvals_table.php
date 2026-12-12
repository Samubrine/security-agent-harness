<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('action_approvals', function (Blueprint $table) {
            $table->uuid('id')->primary();
            $table->foreignId('user_id')->constrained('users')->cascadeOnDelete();
            $table->foreignId('security_alert_id')->nullable()->constrained('security_alerts')->cascadeOnDelete();
            $table->foreignId('server_id')->nullable()->constrained('servers')->nullOnDelete();
            $table->string('alert_id', 128)->index();
            $table->string('run_id', 80)->nullable()->index();
            $table->string('action_id', 80)->index();
            $table->string('action_type', 64);
            $table->string('target_alias', 64);
            $table->json('parameters')->nullable();
            $table->char('args_hash', 64); // SHA-256(action_type + target_alias + canonical args) (APR-02)
            $table->text('prompt_shown'); // Spotlighted T3 text presented to Owner
            $table->unsignedInteger('rollback_ttl_seconds')->nullable();
            $table->string('decision', 24)->default('pending')->index(); // pending | approved | declined | expired
            $table->timestamp('decided_at')->nullable();
            $table->timestamp('expires_at')->index(); // APR-03: 15-minute expiry
            $table->json('execution_result')->nullable();
            $table->timestamps();

            $table->index(['user_id', 'server_id', 'action_type', 'decision'], 'action_approvals_dedup_idx');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('action_approvals');
    }
};
