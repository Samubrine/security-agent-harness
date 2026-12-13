<?php

namespace App\Http\Controllers\Api;

use App\Contracts\SiemAlertV1;
use App\Http\Controllers\Controller;
use App\Jobs\ProcessSecurityAlertJob;
use App\Models\IngestToken;
use App\Models\SecurityAlert;
use App\Security\IngestRequestVerifier;
use App\Support\Audit;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\ValidationException;
use InvalidArgumentException;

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
     *
     * Nothing is written to the database for an anonymous caller: an oversize body or an unknown
     * bearer token is logged to the application log, not `audit_logs`, so it cannot be grown
     * without a valid token.
     */
    public function ingest(Request $request, IngestRequestVerifier $verifier): JsonResponse
    {
        $maxBytes = (int) config('agent.ingest.max_body_bytes', 1_048_576);
        $rawBody = $request->getContent();
        if (strlen($rawBody) > $maxBytes) {
            Log::notice('ingest rejected before authentication', ['reason' => 'body_too_large']);

            return response()->json(['message' => 'Payload too large.'], 413);
        }

        [$token, $failure] = $verifier->verify($request);
        if ($token === null) {
            // A bearer that matches no live token is an anonymous caller: log it, never write it to
            // the database. A real token that fails timestamp/signature checks is already a known
            // principal (and bound by the per-token rate limit), so that rejection stays audited.
            if ($failure === 'invalid_token') {
                Log::notice('ingest rejected before authentication', ['reason' => $failure]);
            } else {
                Audit::record('ingest.rejected', null, 'anonymous', null, ['reason' => $failure]);
            }

            return response()->json(['message' => 'Unauthorized ingest request.'], 401);
        }

        $token->forceFill(['last_used_at' => now()])->saveQuietly();

        $validated = $this->validateAlertPayload($rawBody);
        try {
            $dto = SiemAlertV1::fromArray($validated);
        } catch (InvalidArgumentException $e) {
            throw ValidationException::withMessages(['payload' => [$e->getMessage()]]);
        }

        // ING-02: a token speaks only for its own server.
        $server = $token->server;
        if ($server === null || $server->alias !== $dto->target['host_alias']) {
            Audit::record('ingest.rejected', $token->user_id, 'siem_token', $token, [
                'reason' => 'server_mismatch',
                'host_alias' => $dto->target['host_alias'],
            ]);

            return response()->json(['message' => 'This token is not bound to the alert\'s server.'], 403);
        }

        // ING-05: idempotent per server — duplicates return 200 OK without dispatching a new job.
        $existing = $this->existing($token, $dto->alertId);
        if ($existing !== null) {
            return $this->duplicate($existing);
        }

        try {
            $alert = SecurityAlert::create([
                'user_id' => $token->user_id,
                'server_id' => $server->id,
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
        } catch (UniqueConstraintViolationException $e) {
            // Two deliveries of the same alert raced past the check above.
            $raced = $this->existing($token, $dto->alertId);
            if ($raced === null) {
                throw $e;
            }

            return $this->duplicate($raced);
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
        // `alert_id` is unique per server, not globally (ING-05), so two of the Owner's servers can
        // each hold the same id. `?server_id=` selects one; without it an ambiguous id is refused
        // rather than answered with whichever row happens to sort first (#47).
        $query = SecurityAlert::whereBelongsTo($request->user())->where('alert_id', $alertId);
        $serverId = $request->query('server_id');
        if ($serverId !== null) {
            if (! is_scalar($serverId) || ! ctype_digit((string) $serverId)) {
                throw ValidationException::withMessages(['server_id' => ['The server_id must be an integer.']]);
            }
            $query->where('server_id', (int) $serverId);
        }

        $matches = $query->limit(2)->get();
        if ($matches->count() > 1) {
            return response()->json([
                'message' => 'alert_id exists on more than one of your servers; pass ?server_id=.',
            ], 409);
        }
        $alert = $matches->first();
        if ($alert === null) {
            abort(404);
        }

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

    /**
     * Validate inbound payload strictly against docs/contracts/siem_alert_v1.schema.json.
     *
     * @return array<string, mixed>
     *
     * @throws ValidationException
     */
    private function validateAlertPayload(string $rawBody): array
    {
        // The signed bytes are parsed directly, not `$request->all()`: that merges the query string
        // and form input, and turns `null`, lists and scalars into something that looks valid.
        try {
            $object = json_decode($rawBody, false, 64, JSON_THROW_ON_ERROR);
            $payload = json_decode($rawBody, true, 64, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw ValidationException::withMessages(['payload' => ['The request body must be valid JSON.']]);
        }
        if (! $object instanceof \stdClass || ! is_array($payload)) {
            throw ValidationException::withMessages(['payload' => ['The request body must be a JSON object.']]);
        }

        $allowedByPath = [
            '' => ['schema_version', 'alert_id', 'detected_at', 'siem_source', 'rule', 'target', 'actor', 'evidence_context', 'metadata'],
            'rule' => ['id', 'name', 'category', 'severity'],
            'target' => ['host_alias', 'ip', 'service_hint', 'port_hint'],
            'actor' => ['src_ip', 'user', 'user_agent'],
            'evidence_context' => ['log_alias', 'log_file', 'event_count', 'window_seconds', 'raw_excerpt'],
        ];

        $unexpectedErrors = [];
        foreach ($allowedByPath as $path => $allowed) {
            $node = $path === '' ? $payload : ($payload[$path] ?? null);
            if (! is_array($node) || ($path !== '' && array_is_list($node))) {
                continue;
            }
            foreach (array_keys($node) as $key) {
                if (! in_array($key, $allowed, true)) {
                    $field = $path === '' ? (string) $key : "{$path}.{$key}";
                    $unexpectedErrors[$field][] = "The {$field} field is not permitted by siem_alert_v1.";
                }
            }
        }

        if ($unexpectedErrors !== []) {
            throw ValidationException::withMessages($unexpectedErrors);
        }

        return Validator::make($payload, [
            'schema_version' => ['required', 'string', 'in:1.0'],
            'alert_id' => ['required', 'string', 'regex:/^[A-Za-z0-9._:-]{4,128}$/'],
            'detected_at' => [
                'required',
                'string',
                'regex:/^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$/',
                function (string $attribute, mixed $value, \Closure $fail): void {
                    if (date_create_immutable((string) $value) === false) {
                        $fail("The {$attribute} field must be a valid RFC 3339 date-time.");
                    }
                },
            ],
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
        ])->validate();
    }
}
