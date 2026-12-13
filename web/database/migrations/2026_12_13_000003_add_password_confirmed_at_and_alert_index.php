<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        if (! Schema::hasColumn('action_approvals', 'password_confirmed_at')) {
            Schema::table('action_approvals', function (Blueprint $table) {
                $table->timestamp('password_confirmed_at')->nullable()->after('decided_at');
            });
        }

        Schema::table('security_alerts', function (Blueprint $table) {
            $table->index(['user_id', 'detected_at'], 'security_alerts_user_detected_idx');
        });
    }

    public function down(): void
    {
        if (Schema::hasColumn('action_approvals', 'password_confirmed_at')) {
            Schema::table('action_approvals', function (Blueprint $table) {
                $table->dropColumn('password_confirmed_at');
            });
        }

        Schema::table('security_alerts', function (Blueprint $table) {
            $table->dropIndex('security_alerts_user_detected_idx');
        });
    }
};
