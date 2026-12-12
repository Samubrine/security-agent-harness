<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('servers', function (Blueprint $table) {
            $table->id();
            $table->foreignId('user_id')->constrained('users')->cascadeOnDelete();
            $table->string('name', 120);
            $table->string('alias', 64);
            $table->string('address', 255);
            $table->string('kind', 32)->default('external'); // external | docker_local
            $table->string('verification_status', 32)->default('unverified'); // unverified | pending | verified | expired
            $table->string('verification_method', 32)->nullable(); // https_well_known (OWN-02) | local_docker_consent (OWN-06) | owner_statement (OWN-04: stays unverified, passive log analysis only)
            $table->string('verification_token', 128)->nullable();
            $table->timestamp('verification_token_expires_at')->nullable();
            $table->timestamp('verified_at')->nullable();
            $table->timestamp('reverify_due_at')->nullable();
            $table->string('scope_ref', 512)->nullable();
            $table->json('metadata')->nullable();
            $table->timestamps();

            $table->unique(['user_id', 'alias']);
            $table->index(['user_id', 'verification_status']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('servers');
    }
};
