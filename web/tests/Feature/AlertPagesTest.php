<?php

namespace Tests\Feature;

use App\Models\ActionApproval;
use App\Models\SecurityAlert;
use App\Models\User;
use App\Support\AlertPresenter;
use Database\Factories\SecurityAlertFactory;
use Illuminate\Foundation\Testing\RefreshDatabase;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/** Daftar alert and Detail kejadian (#12), rendered from the frozen contract examples. */
class AlertPagesTest extends TestCase
{
    use RefreshDatabase;

    private function alert(User $user, ?string $example = null, array $attributes = []): SecurityAlert
    {
        $factory = SecurityAlert::factory()->for($user);

        return ($example ? $factory->fromExample($example) : $factory)->create($attributes);
    }

    public function test_guests_are_sent_to_login(): void
    {
        $this->get('/alerts')->assertRedirect('/login');
    }

    public function test_empty_list_invites_the_owner_to_wait_for_the_first_alert(): void
    {
        $this->actingAs(User::factory()->create())
            ->get('/alerts?waktu=30-hari')
            ->assertOk()
            ->assertSee('Belum ada alert yang masuk.');
    }

    public function test_list_shows_plain_language_rows_with_status_and_reason(): void
    {
        $user = User::factory()->create();
        $this->alert($user, 'confirmed_threat_awaiting_approval');
        $this->alert($user, 'false_positive');

        $this->actingAs($user)->get('/alerts')
            ->assertOk()
            ->assertSee('Login SSH dicoba 18 kali')
            ->assertSee('AI minta izin untuk 2 tindakan')
            ->assertSee('Disaring AI')
            ->assertSee('Layer 2 verified this alert as a false positive')
            ->assertSee('Probe halaman web')
            ->assertSee('1 belum ditangani dari 2 alert dalam 7 hari. 1 disaring AI', false)
            ->assertSee('Tangani')
            ->assertSee('Lihat');
    }

    public function test_owner_only_sees_their_own_alerts(): void
    {
        $owner = User::factory()->create();
        $other = User::factory()->create();
        $this->alert($owner, 'false_positive', ['host_alias' => 'mine-01']);
        $foreign = $this->alert($other, 'confirmed_threat_awaiting_approval');

        $this->actingAs($owner)->get('/alerts')->assertOk()->assertDontSee('Login SSH dicoba 18 kali');
        $this->actingAs($owner)->get('/alerts/'.$foreign->id)->assertNotFound();
        $this->actingAs($owner)->post('/alerts/'.$foreign->id.'/resolution', ['resolution' => 'resolved'])->assertNotFound();
        $this->assertNull($foreign->fresh()->owner_resolution);
    }

    public function test_high_severity_alert_the_ai_filtered_still_needs_the_owner(): void
    {
        $user = User::factory()->create();
        $alert = $this->alert($user, 'false_positive', ['siem_severity' => 'critical']);
        $payload = $alert->result_payload;
        $payload['alert_summary']['siem_severity'] = 'critical';
        $alert->update(['result_payload' => $payload]);

        $p = AlertPresenter::for($alert->fresh());
        $this->assertSame(AlertPresenter::GROUP_OPEN, $p->group());
        $this->assertSame('tinggi', $p->risk());

        $this->actingAs($user)->get('/alerts?status=disaring')->assertOk()->assertSee('Tidak ada alert yang cocok');
        $this->actingAs($user)->get('/alerts?status=belum')->assertOk()
            ->assertSee('AI menilai aman, tapi risiko tinggi tetap kamu cek');
    }

    public function test_filters_and_counts_come_from_the_same_rows(): void
    {
        $user = User::factory()->create();
        $this->alert($user, 'confirmed_threat_awaiting_approval'); // tinggi, belum, lab-web-01
        $this->alert($user, 'confirmed_threat_auto_handled');      // sedang, belum, lab-web-02
        $this->alert($user, 'false_positive');                     // rendah, disaring, lab-web-02
        $this->alert($user, 'false_positive', ['detected_at' => now()->subDays(20)]); // outside 7 days

        $page = $this->actingAs($user)->get('/alerts?risiko=rendah')->assertOk();
        $page->assertSee('Probe halaman web')->assertDontSee('Login SSH dicoba');
        $this->assertSame(1, $page->viewData('alerts')->total());
        $this->assertEqualsCanonicalizing(['tinggi' => 1, 'sedang' => 1, 'rendah' => 1], $page->viewData('counts')['risiko']);
        $this->assertSame(['disaring' => 1], $page->viewData('counts')['status']);

        $month = $this->actingAs($user)->get('/alerts?waktu=30-hari&server=lab-web-02')->assertOk();
        $this->assertSame(3, $month->viewData('alerts')->total());

        // An unknown filter value is ignored rather than hiding everything.
        $this->assertSame(3, $this->actingAs($user)->get('/alerts?risiko=parah')->viewData('alerts')->total());
    }

    public function test_list_paginates_ten_per_page(): void
    {
        $user = User::factory()->create();
        SecurityAlert::factory()->count(12)->for($user)->fromExample('false_positive')->create();

        $this->actingAs($user)->get('/alerts')->assertSee('Menampilkan 10 dari 12 alert')->assertSee('Berikutnya');
        $this->actingAs($user)->get('/alerts?page=2')->assertSee('Menampilkan 2 dari 12 alert');
    }

    /** @return array<string, array{string}> */
    public static function examples(): array
    {
        return collect(array_keys(SecurityAlertFactory::EXAMPLES))->mapWithKeys(fn ($e) => [$e => [$e]])->all();
    }

    #[DataProvider('examples')]
    public function test_detail_renders_every_contract_example(string $example): void
    {
        $user = User::factory()->create();
        $alert = $this->alert($user, $example);
        $result = $alert->result_payload;

        $page = $this->actingAs($user)->get('/alerts/'.$alert->id)->assertOk()
            ->assertSee('Daftar alert')
            ->assertSee($result['investigation']['executive_summary'])
            ->assertSee('Perjalanan kejadian')
            ->assertSee('Pemeriksaan silang dan celah bukti');

        foreach ($result['investigation']['findings'] as $finding) {
            $page->assertSee($finding['title']);
            foreach ($finding['evidence_refs'] as $ref) {
                $page->assertSee($ref['artifact_sha256']); // SHA-256 evidence drawer
            }
        }
        foreach ($result['escalation']['proposed_actions'] ?? [] as $action) {
            $page->assertSee($action['title']);
        }
    }

    public function test_back_button_returns_to_the_filtered_list(): void
    {
        $user = User::factory()->create();
        $alert = $this->alert($user, 'false_positive');
        $list = route('alerts.index', ['risiko' => 'rendah', 'page' => 1]);

        $this->actingAs($user)->from($list)->get('/alerts/'.$alert->id)
            ->assertSee('class="back" href="'.e($list).'"', false);

        // Coming from anywhere else (or another site) falls back to the plain list.
        $this->actingAs($user)->from('https://evil.test/alerts?x=1')->get('/alerts/'.$alert->id)
            ->assertSee('class="back" href="'.route('alerts.index').'"', false);
    }

    public function test_detail_shows_pending_actions_and_evidence_range(): void
    {
        $user = User::factory()->create();
        $alert = $this->alert($user, 'confirmed_threat_awaiting_approval');

        $this->actingAs($user)->get('/alerts/'.$alert->id)
            ->assertSee('Risiko tinggi')
            ->assertSee('Menunggu izinmu')
            ->assertSee('Sudah dijalankan AI')
            ->assertSee('Saran, kerjakan sendiri')
            ->assertSee('412 sampai 589')
            ->assertSee('native:nmap')
            ->assertSee('Rantai bukti utuh');
    }

    public function test_detail_shows_cross_checks_and_evidence_gaps(): void
    {
        $user = User::factory()->create();
        $alert = $this->alert($user, 'confirmed_threat_tier3_advisory');
        $payload = $alert->result_payload;
        $payload['investigation']['cross_checks'] = [[
            'subject' => 'openssh version on port 22',
            'relation' => 'conflict',
            'sources' => [['provider' => 'native:nmap', 'version' => '8.2p1'], ['provider' => 'native:banner', 'version' => '9.6p1']],
        ]];
        $payload['investigation']['evidence_gaps'] = [[
            'id' => 'g-1', 'kind' => 'missing_capability', 'capability' => 'version_check', 'impact' => 'CVE match is unverified',
        ]];
        $alert->update(['result_payload' => $payload]);

        $this->actingAs($user)->get('/alerts/'.$alert->id)
            ->assertSee('openssh version on port 22')
            ->assertSee('Sumber bertentangan')
            ->assertSee('Celah bukti: CVE match is unverified');
    }

    public function test_detail_renders_evidence_with_optional_keys_missing(): void
    {
        $user = User::factory()->create();
        $alert = $this->alert($user, 'confirmed_threat_tier3_advisory');
        $payload = $alert->result_payload;
        $payload['investigation']['findings'][0]['evidence_refs'] = [['artifact_sha256' => str_repeat('a', 64)]];
        $alert->update(['result_payload' => $payload]);

        $this->actingAs($user)->get('/alerts/'.$alert->id)
            ->assertOk()
            ->assertSee(str_repeat('a', 64))
            ->assertSee('Sumber tidak tercatat')
            ->assertDontSee('Rentang byte');
    }

    public function test_queued_alert_shows_raw_siem_lines_until_the_ai_is_done(): void
    {
        $user = User::factory()->create();
        $alert = $this->alert($user);

        $this->actingAs($user)->get('/alerts/'.$alert->id)->assertOk()
            ->assertSee('AI belum selesai memeriksa alert ini.')
            ->assertSee('Accepted password for deploy from 198.51.100.44', false)
            ->assertSee('Menunggu giliran diperiksa');
    }

    public function test_owner_can_close_and_reopen_an_alert(): void
    {
        $user = User::factory()->create();
        $alert = $this->alert($user, 'confirmed_threat_auto_handled');

        $this->actingAs($user)->post('/alerts/'.$alert->id.'/resolution', ['resolution' => 'not_a_threat'])
            ->assertRedirect('/alerts/'.$alert->id);
        $this->assertSame('not_a_threat', $alert->fresh()->owner_resolution);
        $this->assertSame(AlertPresenter::GROUP_DONE, AlertPresenter::for($alert->fresh())->group());
        $this->actingAs($user)->get('/alerts?status=selesai')->assertSee('Kamu tandai bukan ancaman');

        $this->actingAs($user)->post('/alerts/'.$alert->id.'/resolution', ['resolution' => 'reopen']);
        $this->assertNull($alert->fresh()->owner_resolution);

        $this->actingAs($user)->post('/alerts/'.$alert->id.'/resolution', ['resolution' => 'delete'])
            ->assertSessionHasErrors('resolution');
    }

    public function test_tier3_advisory_is_not_listed_as_ai_already_acted(): void
    {
        $user = User::factory()->create();
        $this->alert($user, 'confirmed_threat_tier3_advisory');

        $this->actingAs($user)->get('/alerts')->assertOk()
            ->assertSee('AI memberi saran, kerjakan sendiri')
            ->assertDontSee('AI sudah bertindak, cek hasilnya');
    }

    public function test_only_an_ai_filtered_alert_can_be_marked_a_threat(): void
    {
        $user = User::factory()->create();
        $open = $this->alert($user, 'confirmed_threat_auto_handled');
        $filtered = $this->alert($user, 'false_positive');

        $this->actingAs($user)->post('/alerts/'.$open->id.'/resolution', ['resolution' => SecurityAlert::MARKED_THREAT])
            ->assertSessionHasErrors('resolution');
        $this->assertNull($open->fresh()->owner_resolution);

        $this->actingAs($user)->post('/alerts/'.$filtered->id.'/resolution', ['resolution' => SecurityAlert::MARKED_THREAT])
            ->assertRedirect('/alerts/'.$filtered->id);
        $this->assertSame(SecurityAlert::MARKED_THREAT, $filtered->fresh()->owner_resolution);
    }

    public function test_triage_decisions_are_audited(): void
    {
        $user = User::factory()->create();
        $filtered = $this->alert($user, 'false_positive');

        $this->actingAs($user)->post('/alerts/'.$filtered->id.'/resolution', ['resolution' => SecurityAlert::MARKED_THREAT])
            ->assertRedirect('/alerts/'.$filtered->id);

        $this->assertDatabaseHas('audit_logs', [
            'user_id' => $user->id,
            'event_type' => 'alert.resolution.updated',
            'subject_type' => SecurityAlert::class,
            'subject_id' => (string) $filtered->id,
        ]);
    }

    public function test_another_owners_alert_cannot_be_resolved(): void
    {
        $owner = User::factory()->create();
        $alert = $this->alert($owner, 'false_positive');

        $this->actingAs(User::factory()->create())
            ->post('/alerts/'.$alert->id.'/resolution', ['resolution' => 'resolved'])
            ->assertNotFound();
        $this->assertNull($alert->fresh()->owner_resolution);
    }

    public function test_pending_tier2_actions_get_approve_and_decline_bound_to_their_sha256(): void
    {
        $user = User::factory()->create();
        $alert = $this->alert($user, 'confirmed_threat_awaiting_approval');
        $action = collect($alert->result_payload['escalation']['proposed_actions'])->firstWhere('action_id', 'act-blk-0042-02');
        $hash = ActionApproval::computeArgsHash($action['action_type'], $action['target_alias'], $action['parameters']);

        $this->actingAs($user)->get('/alerts/'.$alert->id)->assertOk()
            ->assertSee('x-data="approveAction"', false)
            ->assertSee(route('api.v1.alerts.actions.resolve', ['alert_id' => '__ALERT__', 'action_id' => '__ACTION__']), false)
            ->assertSee('Izinkan')
            ->assertSee('Tolak')
            ->assertSee($hash)
            ->assertSee('198.51.100.44')
            ->assertSee('setelah 60 menit')
            ->assertSee('Password akunmu');
    }

    /**
     * An approved action whose execution was refused, failed or reaped must not read as done:
     * the latest receipt decides its state, in plain Indonesian.
     *
     * @return array<string, array{0: string, 1: list<string>, 2: string, 3: string}>
     */
    public static function receiptOutcomes(): array
    {
        return [
            'executed' => ['executed', [], 'Sudah dijalankan', 'Kamu izinkan'],
            'hmac secret missing' => ['denied', ['approval_hmac_secret_missing'], 'Belum bisa dijalankan', 'HARNESS_APPROVAL_HMAC_SECRET'],
            'stale claim reaped' => ['failed', ['worker_claim_stale'], 'Terhenti di tengah jalan', 'minta izin baru'],
            'harness failed' => ['failed', ['harness_process_failed'], 'Gagal dijalankan', 'log AEGIS'],
            'approval expired' => ['expired', ['approval_expired'], 'Izin kedaluwarsa', '15 menit'],
            'scope missing' => ['denied', ['user_scope_missing'], 'Belum bisa dijalankan', 'Verifikasi server'],
        ];
    }

    #[DataProvider('receiptOutcomes')]
    public function test_approved_action_shows_its_execution_outcome(string $status, array $reasons, string $state, string $text): void
    {
        $user = User::factory()->create();
        $alert = $this->alert($user, 'confirmed_threat_awaiting_approval');
        $payload = $alert->result_payload;
        foreach ($payload['escalation']['proposed_actions'] as &$a) {
            if ($a['action_id'] === 'act-blk-0042-02') {
                $a['approval_status'] = 'approved';
            }
        }
        unset($a);
        $alert->update(['result_payload' => $payload, 'action_receipts' => [[
            'receipt_id' => 'rcpt-1', 'action_id' => 'act-blk-0042-02', 'status' => $status,
            'policy_reasons' => $reasons, 'output_summary' => 'Refusing non-dry-run Tier 2 execution (#49 H-01).',
        ]]]);

        $page = $this->actingAs($user)->get('/alerts/'.$alert->id)->assertOk()
            ->assertSee($state)
            ->assertSee($text);
        if ($status !== 'executed') {
            // The developer summary is folded under Detail teknis, never the main line.
            $page->assertSeeInOrder(['Detail teknis', 'Refusing non-dry-run Tier 2 execution']);
        }
    }

    public function test_tier3_advisory_is_a_copyable_step_with_a_lockout_warning_and_no_execute_button(): void
    {
        $user = User::factory()->create();
        $alert = $this->alert($user, 'confirmed_threat_tier3_advisory');

        $this->actingAs($user)->get('/alerts/'.$alert->id)->assertOk()
            ->assertSee('Saran, kerjakan sendiri')
            ->assertSee('Bisa memutus aksesmu ke server.')
            ->assertSee('Verify key-based login in a separate session before restarting sshd.')
            ->assertSee('Salin')
            ->assertDontSee('Izinkan')
            ->assertDontSee('x-data="approveAction"', false)
            ->assertDontSee('Password akunmu');
    }
}
