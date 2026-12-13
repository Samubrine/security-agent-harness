<?php

namespace App\Http\Controllers\Api;

use App\Contracts\SiemAlertV1;
use App\Http\Controllers\Controller;
use App\Jobs\ProcessSecurityAlertJob;
use App\Models\SecurityAlert;
use App\Models\Server;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class AlertIngestController extends Controller
{
    /**
     * POST /api/v1/alerts/ingest (siem_alert_v1)
     *
     * Validates Bearer/HMAC when configured (ING-01..04), enforces alert_id idempotency (ING-05),
     * persists SecurityAlert, and dispatches ProcessSecurityAlertJob asynchronously (202 Accepted).
     */
    public function ingest(Request $request): JsonResponse
    {
        if (! $this->verifyIngestAuth($request)) {
            return response()->json(['message' => 'Unauthorized ingest request.'], 401);
        }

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

        $dto = SiemAlertV1::fromArray($validated);
        $userId = $request->user()?->id;
        $server = $userId !== null
            ? Server::where('user_id', $userId)->where('alias', $dto->target['host_alias'])->first()
            : null;

        // ING-05: idempotent on (server_id, alert_id) — duplicates return 200 OK without dispatching a new job.
        $existing = SecurityAlert::where('alert_id', $dto->alertId)
            ->when($server !== null, fn ($q) => $q->where('server_id', $server->id))
            ->first();
        if ($existing !== null) {
            return response()->json([
                'alert_id' => $existing->alert_id,
                'pipeline_status' => $existing->pipeline_status,
                'duplicate' => true,
                'status_url' => url('/api/v1/alerts/'.$existing->alert_id),
            ], 200);
        }

        $alert = SecurityAlert::create([
            'user_id' => $userId,
            'server_id' => $server?->id,
            'alert_id' => $dto->alertId,
            'siem_source' => $dto->siemSource,
            'rule_id' => $dto->rule['id'],
            'rule_name' => $dto->rule['name'],
            'rule_category' => $dto->rule['category'] ?? null,
            'siem_severity' => $dto->rule['severity'],
            'host_alias' => $dto->target['host_alias'],
            'src_ip' => $dto->actor['src_ip'] ?? null,
            'log_file' => $dto->evidenceContext['log_file'] ?? null,
            'pipeline_status' => 'queued',
            'detected_at' => $dto->detectedAt,
            'inbound_payload' => $dto->toArray(),
        ]);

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

    private function verifyIngestAuth(Request $request): bool
    {
        $expectedToken = (string) config('agent.ingest.token', '');
        $hmacSecret = (string) config('agent.ingest.hmac_secret', '');
        $maxSkew = (int) config('agent.ingest.skew_seconds', 300);

        if ($expectedToken !== '') {
            $provided = (string) $request->bearerToken();
            if ($provided === '' || ! hash_equals($expectedToken, $provided)) {
                return false;
            }
        }

        if ($hmacSecret !== '') {
            $timestamp = (string) $request->header('X-AEGIS-Timestamp', '');
            $signature = (string) $request->header('X-AEGIS-Signature', '');
            if ($timestamp === '' || ! ctype_digit($timestamp) || abs(time() - (int) $timestamp) > $maxSkew) {
                return false;
            }
            $expectedSig = 'v1='.hash_hmac('sha256', $timestamp.'.'.$request->getContent(), $hmacSecret);
            if ($signature === '' || ! hash_equals($expectedSig, $signature)) {
                return false;
            }
        }

        return true;
    }
}
