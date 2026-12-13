<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Bind security alerts to the server that reported them (#7, ING-02, ING-05).
 *
 * alert_id was unique across the whole table, so an ingest token belonging to one account
 * could pre-claim another account's alert_id and have the real alert dropped as a duplicate.
 * Idempotency is now scoped per server.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('security_alerts', function (Blueprint $table) {
            $table->foreignId('server_id')->nullable()->after('user_id')->constrained('servers')->nullOnDelete();
            $table->string('rule_category', 32)->nullable()->after('rule_name');

            $table->dropUnique(['alert_id']);
            $table->unique(['server_id', 'alert_id']);
            $table->index(['user_id', 'alert_id']);
        });
    }

    public function down(): void
    {
        Schema::table('security_alerts', function (Blueprint $table) {
            $table->dropIndex(['user_id', 'alert_id']);
            $table->dropUnique(['server_id', 'alert_id']);
            $table->unique('alert_id');

            $table->dropColumn('rule_category');
            $table->dropConstrainedForeignId('server_id');
        });
    }
};
