<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * The owner's own decision on an alert (#12, design.md §6): "Tandai selesai" closes it as
 * resolved, "Bukan ancaman" closes it as a false alarm. Kept apart from pipeline_status, which
 * stays what the AI pipeline reported.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('security_alerts', function (Blueprint $table) {
            $table->string('owner_resolution', 24)->nullable()->after('disposition'); // resolved | not_a_threat
            $table->timestamp('owner_resolved_at')->nullable()->after('owner_resolution');
        });
    }

    public function down(): void
    {
        Schema::table('security_alerts', function (Blueprint $table) {
            $table->dropColumn(['owner_resolution', 'owner_resolved_at']);
        });
    }
};
