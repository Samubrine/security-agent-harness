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
            $table->foreignId('user_id')->nullable()->constrained()->cascadeOnDelete();
            $table->string('alert_id', 128)->unique();
            $table->string('siem_source', 64);
            $table->string('rule_id', 64);
            $table->string('rule_name', 200);
            $table->string('siem_severity', 16)->index();
            $table->string('host_alias', 64)->index();
            $table->string('src_ip', 64)->nullable();
            $table->string('log_file', 128)->nullable();
            $table->string('pipeline_status', 32)->default('queued')->index();
            $table->string('disposition', 32)->nullable()->index();
            $table->string('run_id', 64)->nullable()->index();
            $table->timestamp('detected_at');
            $table->timestamp('processed_at')->nullable();
            $table->json('inbound_payload');
            $table->json('result_payload')->nullable();
            $table->text('error_message')->nullable();
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('security_alerts');
    }
};
