<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('security_alerts', function (Blueprint $table) {
            $table->id();
            // ING-05 idempotency key. Unique per server, not globally: a global key would let one
            // account's ingest token pre-claim another account's alert_id and have it dropped as a duplicate.
            $table->string('alert_id', 128);
            $table->foreignId('user_id')->constrained('users')->cascadeOnDelete();
            $table->foreignId('server_id')->nullable()->constrained('servers')->nullOnDelete();
            $table->string('siem_source', 64);
            $table->string('rule_id', 64);
            $table->string('rule_name', 200);
            $table->string('rule_category', 32)->nullable();
            $table->string('siem_severity', 16); // info | low | medium | high | critical
            $table->string('host_alias', 64);
            $table->string('src_ip', 64)->nullable();
            $table->string('log_file', 128)->nullable();
            $table->string('pipeline_status', 32)->default('queued')->index();
            $table->string('disposition', 32)->nullable()->index();
            $table->string('overall_severity', 16)->nullable();
            $table->string('run_id', 80)->nullable()->index();
            $table->json('inbound_payload');
            $table->json('investigation')->nullable();
            $table->json('escalation')->nullable();
            $table->text('filter_reason')->nullable();
            $table->text('error')->nullable();
            $table->timestamp('detected_at');
            $table->timestamp('processed_at')->nullable();
            $table->timestamp('closed_at')->nullable();
            $table->timestamps();

            $table->unique(['server_id', 'alert_id']);
            $table->index(['user_id', 'alert_id']);
            $table->index(['user_id', 'pipeline_status']);
            $table->index(['user_id', 'detected_at']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('security_alerts');
    }
};
