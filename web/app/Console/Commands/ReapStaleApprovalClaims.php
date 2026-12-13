<?php

namespace App\Console\Commands;

use App\Models\ActionApproval;
use App\Models\AuditLog;
use App\Models\SecurityAlert;
use Carbon\CarbonImmutable;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/**
 * Reap stuck `executing` approval claims and `rolling_back` receipt claims after a worker hard kill (#60).
 *
 * Fail-closed: never auto-re-executes a crashed action (it may have partially applied). Marks the
 * stale claim as `failed` and writes an audit record so the Owner can inspect and re-approve fresh.
 */
class ReapStaleApprovalClaims extends Command
{
    protected $signature = 'aegis:approvals-reap-stale {--minutes=10 : Minutes before an in-progress claim is considered stale}';

    protected $description = 'Mark stale executing/rolling_back Tier 2 claims as failed after a worker crash (#60)';

    public function handle(): int
    {
        $minutes = max(1, (int) $this->option('minutes'));
        $cutoff = CarbonImmutable::now('UTC')->subMinutes($minutes);

        $reapedApprovals = $this->reapStaleApprovals($cutoff);
        $reapedRollbacks = $this->reapStaleRollbacks($cutoff);

        $this->info("Reaped {$reapedApprovals} stale approval claim(s) and {$reapedRollbacks} stale rollback claim(s).");

        return self::SUCCESS;
    }

    private function reapStaleApprovals(CarbonImmutable $cutoff): int
    {
        $count = 0;

        ActionApproval::whereNotNull('execution_result')
            ->orderBy('id')
            ->chunkById(100, function ($approvals) use ($cutoff, &$count): void {
                foreach ($approvals as $approval) {
                    $result = is_array($approval->execution_result) ? $approval->execution_result : [];
                    if (($result['status'] ?? null) !== 'executing') {
                        continue;
                    }
                    $claimedAt = $this->parseUtc($result['claimed_at'] ?? null);
                    if ($claimedAt === null || $claimedAt->greaterThan($cutoff)) {
                        continue;
                    }

                    $reaped = DB::transaction(function () use ($approval, $cutoff): bool {
                        $locked = ActionApproval::whereKey($approval->id)->lockForUpdate()->first();
                        if ($locked === null) {
                            return false;
                        }
                        $current = is_array($locked->execution_result) ? $locked->execution_result : [];
                        if (($current['status'] ?? null) !== 'executing') {
                            return false;
                        }
                        $lockedClaimedAt = $this->parseUtc($current['claimed_at'] ?? null);
                        if ($lockedClaimedAt === null || $lockedClaimedAt->greaterThan($cutoff)) {
                            return false;
                        }

                        $receipt = [
                            'schema_version' => '1.0',
                            'receipt_id' => 'rcpt-'.Str::lower(Str::random(10)),
                            'action_id' => (string) $locked->action_id,
                            'alert_id' => (string) $locked->alert_id,
                            'action_type' => (string) $locked->action_type,
                            'template_id' => (string) ($locked->parameters['template_id'] ?? 'unknown'),
                            'tier' => 2,
                            'target_alias' => (string) $locked->target_alias,
                            'status' => 'failed',
                            'policy_verdict' => 'deny',
                            'policy_reasons' => ['worker_claim_stale'],
                            'executed_at' => null,
                            'ttl_seconds' => null,
                            'rollback_due_at' => null,
                            'rollback_action' => null,
                            'rollback_params' => [],
                            'args_sha256' => null,
                            'approval_id' => (string) $locked->id,
                            'dry_run' => true,
                            'adapter' => 'laravel_stale_reaper',
                            'command_preview' => [],
                            'output_summary' => 'Execution claim timed out (worker may have been killed); inspect target and request a fresh approval.',
                        ];
                        $receipt['receipt_sha256'] = 'sha256:'.hash('sha256', (string) json_encode($receipt, JSON_UNESCAPED_SLASHES));

                        $locked->update(['execution_result' => $receipt]);

                        if ($locked->security_alert_id !== null) {
                            $alert = SecurityAlert::whereKey($locked->security_alert_id)->lockForUpdate()->first();
                            if ($alert !== null) {
                                $receipts = is_array($alert->action_receipts) ? $alert->action_receipts : [];
                                $receipts[] = $receipt;
                                $alert->update(['action_receipts' => $receipts]);
                            }
                        }

                        AuditLog::create([
                            'user_id' => $locked->user_id,
                            'event_type' => 'action.execution.stale_failed',
                            'actor_type' => 'system',
                            'subject_type' => ActionApproval::class,
                            'subject_id' => (string) $locked->id,
                            'context' => [
                                'alert_id' => $locked->alert_id,
                                'action_id' => $locked->action_id,
                                'claimed_at' => $current['claimed_at'] ?? null,
                                'reason' => 'worker_claim_stale',
                            ],
                        ]);

                        return true;
                    });

                    if ($reaped) {
                        $count++;
                    }
                }
            });

        return $count;
    }

    private function reapStaleRollbacks(CarbonImmutable $cutoff): int
    {
        $count = 0;

        SecurityAlert::whereNotNull('action_receipts')
            ->orderBy('id')
            ->chunkById(100, function ($alerts) use ($cutoff, &$count): void {
                foreach ($alerts as $alert) {
                    $receipts = is_array($alert->action_receipts) ? $alert->action_receipts : [];
                    $hasStale = false;
                    foreach ($receipts as $entry) {
                        if (($entry['status'] ?? null) !== 'rolling_back') {
                            continue;
                        }
                        $claimedAt = $this->parseUtc($entry['claimed_at'] ?? null);
                        if ($claimedAt !== null && $claimedAt->lessThanOrEqualTo($cutoff)) {
                            $hasStale = true;
                            break;
                        }
                    }
                    if (! $hasStale) {
                        continue;
                    }

                    $reapedHere = DB::transaction(function () use ($alert, $cutoff): int {
                        $locked = SecurityAlert::whereKey($alert->id)->lockForUpdate()->first();
                        if ($locked === null) {
                            return 0;
                        }
                        $list = is_array($locked->action_receipts) ? $locked->action_receipts : [];
                        $updated = 0;

                        foreach ($list as $idx => $entry) {
                            if (($entry['status'] ?? null) !== 'rolling_back') {
                                continue;
                            }
                            $claimedAt = $this->parseUtc($entry['claimed_at'] ?? null);
                            if ($claimedAt === null || $claimedAt->greaterThan($cutoff)) {
                                continue;
                            }

                            $failed = [
                                'schema_version' => '1.0',
                                'rollback_id' => 'rbk-'.Str::lower(Str::random(10)),
                                'receipt_id' => (string) ($entry['receipt_id'] ?? 'unknown'),
                                'action_id' => (string) ($entry['action_id'] ?? 'unknown'),
                                'target_alias' => (string) ($entry['target_alias'] ?? $locked->host_alias),
                                'rollback_action' => (string) ($entry['rollback_action'] ?? 'none'),
                                'rollback_params' => [],
                                'status' => 'failed',
                                'policy_verdict' => 'deny',
                                'policy_reasons' => ['worker_rollback_claim_stale'],
                                'rolled_back_at' => null,
                                'dry_run' => (bool) ($entry['dry_run'] ?? true),
                                'adapter' => 'laravel_stale_reaper',
                                'command_preview' => [],
                                'output_summary' => 'Rollback claim timed out (worker may have been killed); verify target state and retry if needed.',
                            ];
                            $failed['receipt_sha256'] = 'sha256:'.hash('sha256', (string) json_encode($failed, JSON_UNESCAPED_SLASHES));
                            $list[$idx] = $failed;
                            $updated++;

                            AuditLog::create([
                                'user_id' => $locked->user_id,
                                'event_type' => 'action.rollback.stale_failed',
                                'actor_type' => 'system',
                                'subject_type' => SecurityAlert::class,
                                'subject_id' => $locked->alert_id,
                                'context' => [
                                    'receipt_id' => $failed['receipt_id'],
                                    'action_id' => $failed['action_id'],
                                    'claimed_at' => $entry['claimed_at'] ?? null,
                                    'reason' => 'worker_rollback_claim_stale',
                                ],
                            ]);
                        }

                        if ($updated > 0) {
                            $locked->update(['action_receipts' => $list]);
                        }

                        return $updated;
                    });

                    $count += $reapedHere;
                }
            });

        return $count;
    }

    private function parseUtc(mixed $value): ?CarbonImmutable
    {
        if (! is_string($value) || trim($value) === '') {
            return null;
        }
        try {
            return CarbonImmutable::parse($value)->utc();
        } catch (\Throwable) {
            return null;
        }
    }
}
