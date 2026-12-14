<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * The owner's choice of model (Pengaturan, Model AI, #46): a key of config('agent.llm_profiles').
 * Null means the server's default profile. Only the name is stored; endpoints and API keys stay in
 * the server's .env.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('users', function (Blueprint $table) {
            $table->string('llm_profile', 32)->nullable()->after('password');
        });
    }

    public function down(): void
    {
        Schema::table('users', function (Blueprint $table) {
            $table->dropColumn('llm_profile');
        });
    }
};
