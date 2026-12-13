<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use App\Models\AuditLog;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;

/**
 * Read-only, Owner-scoped audit log feed (AUD-01..03, AUTHZ-01..04).
 *
 * Intentionally exposes GET only: audit logs cannot be modified or deleted through the app.
 */
class AuditLogController extends Controller
{
    public function index(Request $request): JsonResponse
    {
        Gate::forUser($request->user())->authorize('viewAny', AuditLog::class);

        $query = AuditLog::whereBelongsTo($request->user())->latest('id');

        $eventType = $request->query('event_type');
        if (is_string($eventType) && $eventType !== '') {
            $query->where('event_type', $eventType);
        }

        $logs = $query->limit(100)->get()->map(fn (AuditLog $log) => [
            'id' => $log->id,
            'event_type' => $log->event_type,
            'actor_type' => $log->actor_type,
            'subject_type' => $log->subject_type,
            'subject_id' => $log->subject_id,
            'ip_address' => $log->ip_address,
            'context' => $log->context,
            'created_at' => $log->created_at?->toIso8601String(),
        ])->values();

        return response()->json(['data' => $logs, 'meta' => ['total' => $logs->count()]]);
    }
}
