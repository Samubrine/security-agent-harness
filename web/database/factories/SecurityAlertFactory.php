<?php

namespace Database\Factories;

use App\Models\SecurityAlert;
use App\Models\User;
use Illuminate\Database\Eloquent\Factories\Factory;
use Illuminate\Support\Str;

/**
 * Alerts built from the frozen contract examples in docs/contracts/examples, so the UI is
 * developed and tested against the same payloads the pipeline will return.
 *
 * @extends Factory<SecurityAlert>
 */
class SecurityAlertFactory extends Factory
{
    /** Example file => the SIEM rule category it stands for. */
    public const EXAMPLES = [
        'confirmed_threat_awaiting_approval' => 'authentication',
        'confirmed_threat_auto_handled' => 'web_attack',
        'confirmed_threat_tier3_advisory' => 'vulnerability',
        'false_positive' => 'web_attack',
    ];

    public function definition(): array
    {
        $siem = self::example('siem_alert_v1.sample');
        $alertId = 'siem-'.Str::lower(Str::random(10));
        $siem['alert_id'] = $alertId;

        return [
            'user_id' => User::factory(),
            'alert_id' => $alertId,
            'siem_source' => $siem['siem_source'],
            'rule_id' => $siem['rule']['id'],
            'rule_name' => $siem['rule']['name'],
            'rule_category' => $siem['rule']['category'],
            'siem_severity' => $siem['rule']['severity'],
            'host_alias' => $siem['target']['host_alias'],
            'src_ip' => $siem['actor']['src_ip'],
            'log_file' => $siem['evidence_context']['log_file'],
            'pipeline_status' => 'queued',
            'detected_at' => now()->subMinutes(5),
            'inbound_payload' => $siem,
        ];
    }

    /** An alert the pipeline has finished, carrying one of the frozen result examples. */
    public function fromExample(string $name): static
    {
        return $this->state(function (array $attributes) use ($name) {
            $result = self::example($name);
            $result['alert_id'] = $attributes['alert_id'];
            $summary = $result['alert_summary'];
            $inbound = $attributes['inbound_payload'];
            $inbound['rule'] = [
                'id' => $summary['rule_id'],
                'name' => $summary['rule_name'],
                'category' => self::EXAMPLES[$name] ?? 'other',
                'severity' => $summary['siem_severity'],
            ];
            $inbound['target']['host_alias'] = $summary['host_alias'];
            $inbound['actor']['src_ip'] = $summary['src_ip'];
            // The SIEM sample is an SSH burst: only the authentication example keeps its line count.
            if ((self::EXAMPLES[$name] ?? null) !== 'authentication') {
                unset($inbound['evidence_context']['event_count']);
            }

            return [
                'rule_id' => $summary['rule_id'],
                'rule_name' => $summary['rule_name'],
                'rule_category' => self::EXAMPLES[$name] ?? 'other',
                'siem_severity' => $summary['siem_severity'],
                'host_alias' => $summary['host_alias'],
                'src_ip' => $summary['src_ip'],
                'log_file' => $summary['log_file'],
                'pipeline_status' => $result['pipeline_status'],
                'disposition' => $result['investigation']['disposition'] ?? null,
                'run_id' => $result['investigation']['run_id'] ?? null,
                'processed_at' => now(),
                'inbound_payload' => $inbound,
                'result_payload' => $result,
            ];
        });
    }

    /** @return array<string, mixed> */
    public static function example(string $name): array
    {
        $path = dirname(base_path()).'/docs/contracts/examples/'.$name.'.json';

        return json_decode((string) file_get_contents($path), true, flags: JSON_THROW_ON_ERROR);
    }
}
