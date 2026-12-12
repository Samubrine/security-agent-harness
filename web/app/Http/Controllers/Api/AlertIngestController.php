<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use App\Jobs\ProcessSecurityAlertJob;
use App\Models\IngestToken;
use App\Models\SecurityAlert;
use App\Security\IngestRequestVerifier;
use App\Support\Audit;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class AlertIngestController extends Controller
{
    /**
     * POST /api/v1/alerts/ingest (siem_alert_v1)
     *
     * Order of checks, each answered with the status the Layer 1 sender expects:
     *   413 body over the size limit (permanent)
     *   401 unknown/revoked token, missing or stale timestamp, bad signature (ING-01..04, permanent)
     *   422 payload fails siem_alert_v1 (permanent)
     *   403 alert names a server other than the token's own (ING-02, permanent)
     *   200 alert_id already received for this server (ING-05)
     *   202 accepted; ProcessSecurityAlertJob runs asynchronously
     * 429 comes from the `ingest` rate limiter before this method runs (ING-06).
     */
    public function ingest(Request $request, IngestRequestVerifier $verifier): JsonResponse
    {
        $maxBytes = (int) config('agent.ingest.max_body_bytes', 1_048_576);
        if (strlen($request->getContent()) > $maxBytes) {
            Audit::record('ingest.rejected', null, 'anonymous', null, ['reason' => 'body_too_large']);

            return response()->json(['message' => 'Payload too large.'], 413);
        }

        [$token, $failure] = $verifier->verify($request);
        if ($token === null) {
            Audit::record('ingest.rejected', null, 'anonymous', null, ['reason' => $failure]);

            return response()->json(['message' => 'Unauthorized ingest request.'], 401);
        }

        $token->forceFill(['last_used_at' => now()])->saveQuietly();

        $validated = $request->validate([
            'schema_version' => ['required', 'string', 'in:1.0'],
            'alert_id' => ['required', 'string', 'regex:/^[A-Za-z0-9._:-]{4,128}$/'],
            'detected_at' => ['required', 'date'],
            'siem_source' => ['required', 'string', 'min:1', 'max:64'],
            'rule' => ['required', 'array'],
            'rule.id' => ['required', 'string', 'min:1', 'max:64'],
            'rule.name' => ['required', 'string', 'min:1', 'max:200'],
            'rule.category' => ['nullable', 'string', 'in:authentication,web_attack,port_scan,service_anomaly,vulnerability,policy_drift,other'],
            'rule.severity' => ['required', 'string', 'in:info,low,medium,high,critical'],
            'target' => ['required', 'array'],
            'target.host_alias' => ['required', 'string', 'regex:/^[A-Za-z0-9._-]{1,64}$/'],
            'target.ip' => ['nullable', 'string', 'max:64'],
            'target.service_hint' => ['nullable', 'string', 'max:64'],
            'target.port_hint' => ['nullable', 'integer', 'min:1', 'max:65535'],
            'actor' => ['nullable', 'array'],
            'actor.src_ip' => ['nullable', 'string', 'max:64'],
            'actor.user' => ['nullable', 'string', 'max:128'],
            'actor.user_agent' => ['nullable', 'string', 'max:512'],
            'evidence_context' => ['required', 'array'],
            'evidence_context.log_alias' => ['nullable', 'string', 'regex:/^[A-Za-z0-9._-]{1,64}$/'],
            'evidence_context.log_file' => ['nullable', 'string', 'regex:/^[A-Za-z0-9._\/-]{1,128}$/'],
            'evidence_context.event_count' => ['nullable', 'integer', 'min:1'],
            'evidence_context.window_seconds' => ['nullable', 'integer', 'min:1'],
            'evidence_context.raw_excerpt' => ['required', 'array', 'min:1', 'max:20'],
            'evidence_context.raw_excerpt.*' => ['required', 'string', 'max:2048'],
            'metadata' => ['nullable', 'array'],
        ]);

        // ING-02: a token speaks only for its own server.
        $server = $token->server;
        if ($server === null || $server->alias !== $validated['target']['host_alias']) {
            Audit::record('ingest.rejected', $token->user_id, 'siem_token', $token, [
                'reason' => 'server_mismatch',
                'host_alias' => $validated['target']['host_alias'],
            ]);

            return response()->json(['message' => 'This token is not bound to the alert\'s server.'], 403);
        }

        // ING-05: idempotent per server — duplicates return 200 OK without dispatching a new job.
        $existing = $this->existing($token, $validated['alert_id']);
        if ($existing !== null) {
            return $this->duplicate($existing);
        }

        try {
            $alert = SecurityAlert::create([
                'user_id' => $token->user_id,
                'server_id' => $server->id,
                'alert_id' => $validated['alert_id'],
                'siem_source' => $validated['siem_source'],
                'rule_id' => $validated['rule']['id'],
                'rule_name' => $validated['rule']['name'],
                'rule_category' => $validated['rule']['category'] ?? null,
                'siem_severity' => $validated['rule']['severity'],
                'host_alias' => $validated['target']['host_alias'],
                'src_ip' => $validated['actor']['src_ip'] ?? null,
                'log_file' => $validated['evidence_context']['log_file'] ?? null,
                'pipeline_status' => 'queued',
                'detected_at' => $validated['detected_at'],
                'inbound_payload' => $validated,
            ]);
        } catch (UniqueConstraintViolationException) {
            // Two deliveries of the same alert raced past the check above.
            return $this->duplicate($this->existing($token, $validated['alert_id']));
        }

        ProcessSecurityAlertJob::dispatch($alert->id);

        return response()->json([
            'alert_id' => $alert->alert_id,
            'pipeline_status' => 'queued',
            'status_url' => url('/api/v1/alerts/'.$alert->alert_id),
        ], 202);
    }

    /**
     * GET /api/v1/alerts — scoped strictly to the authenticated Owner (AUTHZ-01..04).
     */
    public function index(Request $request): JsonResponse
    {
        $alerts = SecurityAlert::whereBelongsTo($request->user())
            ->latest('detected_at')
            ->limit(100)
            ->get()
            ->map(fn (SecurityAlert $a) => $a->toContractArray())
            ->values();

        return response()->json(['data' => $alerts, 'meta' => ['total' => $alerts->count()]]);
    }

    /**
     * GET /api/v1/alerts/{alertId} — returns 404 for another user's alert (AUTHZ-04).
     */
    public function show(Request $request, string $alertId): JsonResponse
    {
        $alert = SecurityAlert::whereBelongsTo($request->user())
            ->where('alert_id', $alertId)
            ->firstOrFail();

        return response()->json($alert->toContractArray());
    }

    private function existing(IngestToken $token, string $alertId): ?SecurityAlert
    {
        return SecurityAlert::where('server_id', $token->server_id)->where('alert_id', $alertId)->first();
    }

    private function duplicate(SecurityAlert $existing): JsonResponse
    {
        return response()->json([
            'alert_id' => $existing->alert_id,
            'pipeline_status' => $existing->pipeline_status,
            'duplicate' => true,
            'status_url' => url('/api/v1/alerts/'.$existing->alert_id),
        ], 200);
    }
}
