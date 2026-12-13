<?php

namespace Tests\Feature;

use App\Models\User;
use App\Support\ScanRefusal;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Blade;
use Tests\TestCase;

/** The OWN-04 scan refusals, shown in Indonesian with a way to fix them. */
class ScanRefusalTest extends TestCase
{
    use RefreshDatabase;

    private const UNVERIFIED = 'Server `dvwa` is unverified (status: unverified) and restricted to passive log analysis only (OWN-04). Verify ownership before running active scans.';

    public function test_an_unverified_server_points_to_its_verifikasi_dialog(): void
    {
        $r = ScanRefusal::from(self::UNVERIFIED);

        $this->assertSame('dvwa', $r['alias']);
        $this->assertStringContainsString('Server dvwa belum diverifikasi', $r['text']);
        $this->assertSame(route('servers.index', ['verifikasi' => 'dvwa']), $r['url']);
        $this->assertStringContainsString('kedaluwarsa', ScanRefusal::from(str_replace('status: unverified', 'status: expired', self::UNVERIFIED))['text']);
    }

    public function test_an_unregistered_target_points_to_the_server_page(): void
    {
        $r = ScanRefusal::from('Target `lab-web-01` does not belong to a verified server on your account (OWN-04). Register and verify the server before running active scans.');

        $this->assertStringContainsString('lab-web-01 bukan server terverifikasi', $r['text']);
        $this->assertSame(route('servers.index'), $r['url']);
    }

    public function test_other_errors_are_left_alone(): void
    {
        $this->assertNull(ScanRefusal::from('The harness timed out.'));
        $this->assertNull(ScanRefusal::from(null));
        $this->assertStringContainsString('The harness timed out.', Blade::render('<x-scan-refusal message="The harness timed out." />'));
    }

    public function test_the_tool_log_line_carries_the_link(): void
    {
        $html = Blade::render('<x-scan-refusal :message="$m" />', ['m' => self::UNVERIFIED]);

        $this->assertStringContainsString('class="step-error has-action"', $html);
        $this->assertStringContainsString('href="'.route('servers.index', ['verifikasi' => 'dvwa']).'"', $html);
        $this->assertStringContainsString('Verifikasi dvwa', $html);
        $this->assertStringNotContainsString('OWN-04', $html);
    }

    public function test_investigasi_shows_the_refusal_in_indonesian(): void
    {
        $this->actingAs(User::factory()->create())
            ->withSession(['error' => self::UNVERIFIED])
            ->get('/investigations')
            ->assertOk()
            ->assertSee('Server dvwa belum diverifikasi')
            ->assertSee('href="'.route('servers.index', ['verifikasi' => 'dvwa']).'"', false)
            ->assertDontSee('restricted to passive log analysis');
    }
}
