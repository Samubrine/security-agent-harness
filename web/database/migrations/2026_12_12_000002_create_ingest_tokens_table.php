<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('ingest_tokens', function (Blueprint $table) {
            $table->id();
            $table->foreignId('user_id')->constrained('users')->cascadeOnDelete();
            $table->foreignId('server_id')->constrained('servers')->cascadeOnDelete();
            $table->string('name', 120)->default('default');
            $table->char('token_hash', 64)->unique(); // SHA-256 of Bearer token (ING-01)
            $table->string('token_prefix', 16)->nullable();
            $table->text('hmac_secret_encrypted'); // Separate per-server HMAC-SHA256 signing secret (#9 decision)
            $table->timestamp('last_used_at')->nullable();
            $table->timestamp('revoked_at')->nullable();
            $table->timestamps();

            $table->index(['server_id', 'revoked_at']);
            $table->index(['user_id', 'server_id']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('ingest_tokens');
    }
};
