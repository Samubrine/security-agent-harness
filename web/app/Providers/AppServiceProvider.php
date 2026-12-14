<?php

namespace App\Providers;

use App\Agent\AgentRunner;
use App\Agent\ApprovalLedger;
use App\Agent\ClaimChecker;
use App\Agent\Harness\HarnessRunner;
use App\Agent\Harness\RunArchive;
use App\Agent\Harness\RunOwnership;
use App\Agent\Harness\SkillCatalog;
use App\Agent\LlmClient;
use App\Agent\Progress;
use App\Agent\SystemPrompt;
use App\Agent\ToolRegistry;
use App\Agent\Tools\GetInvestigationTool;
use App\Agent\Tools\ListInvestigationsTool;
use App\Agent\Tools\LookupCveTool;
use App\Agent\Tools\NvdClient;
use App\Agent\Tools\RunInvestigationTool;
use App\Agent\Tools\SearchCvesTool;
use App\Security\ActionApprovalService;
use App\Security\Ed25519ScopeSigner;
use App\Security\IngestRequestVerifier;
use App\Security\ScopeMinter;
use App\Security\ServerOwnershipVerifier;
use App\Support\Audit;
use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Lockout;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Logout;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Auth\Events\Registered;
use Illuminate\Auth\Events\Verified;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\URL;
use Illuminate\Support\ServiceProvider;
use Illuminate\Validation\Rules\Password;

class AppServiceProvider extends ServiceProvider
{
    /**
     * Register any application services.
     */
    public function register(): void
    {
        // One per request/job scope: the live progress channel for the next run.
        $this->app->scoped(Progress::class);
        // Stateless (cache-backed, keyed per user): a plain binding avoids sharing state across requests/workers (M-8).
        $this->app->bind(ApprovalLedger::class);
        // Scoped: built for the signed-in owner's model and reset between requests and queued jobs.
        $this->app->scoped(LlmClient::class, fn () => LlmClient::fromConfig());
        $this->app->scoped(HarnessRunner::class, fn () => HarnessRunner::fromConfig());
        $this->app->singleton(RunOwnership::class);
        $this->app->singleton(RunArchive::class, fn (Application $app) => RunArchive::fromConfig($app->make(RunOwnership::class)));
        $this->app->singleton(IngestRequestVerifier::class, fn () => IngestRequestVerifier::fromConfig());
        $this->app->singleton(ActionApprovalService::class);
        $this->app->singleton(Ed25519ScopeSigner::class);
        $this->app->singleton(ScopeMinter::class);
        $this->app->singleton(ServerOwnershipVerifier::class);
        $this->app->bind(SkillCatalog::class, fn () => SkillCatalog::fromConfig());
        $this->app->singleton(NvdClient::class, fn () => NvdClient::fromConfig());

        // The agent's toolbox (scoped because RunInvestigationTool holds the scoped HarnessRunner).
        $this->app->scoped(ToolRegistry::class, fn (Application $app) => new ToolRegistry([
            $app->make(RunInvestigationTool::class),
            $app->make(ListInvestigationsTool::class),
            $app->make(GetInvestigationTool::class),
            $app->make(LookupCveTool::class),
            $app->make(SearchCvesTool::class),
        ]));

        $this->app->bind(AgentRunner::class, fn (Application $app) => new AgentRunner(
            llm: $app->make(LlmClient::class),
            tools: $app->make(ToolRegistry::class),
            systemPrompt: $app->make(SystemPrompt::class),
            maxSteps: (int) config('agent.max_steps'),
            historyMessages: (int) config('agent.history_messages'),
            toolMode: (string) config('agent.llm.tool_mode'),
            progress: $app->make(Progress::class),
            claims: $app->make(ClaimChecker::class),
        ));
    }

    /**
     * Bootstrap any application services.
     */
    public function boot(): void
    {
        $this->bootSecurityBaseline();
        $this->applyForcedRootUrl();

        // PHP on Windows often ships without a CA bundle (cURL error 60). the root scripts/setup.py downloads
        // one and sets AGENT_CA_BUNDLE, so teammates never have to edit php.ini.
        $bundle = config('agent.ca_bundle')
            ?: (is_file(storage_path('app/cacert.pem')) ? storage_path('app/cacert.pem') : null);

        if (! $bundle && PHP_OS_FAMILY === 'Windows') {
            $candidates = [
                getenv('APPDATA').DIRECTORY_SEPARATOR.'Python'.DIRECTORY_SEPARATOR.'Python313'.DIRECTORY_SEPARATOR.'site-packages'.DIRECTORY_SEPARATOR.'certifi'.DIRECTORY_SEPARATOR.'cacert.pem',
                getenv('LOCALAPPDATA').DIRECTORY_SEPARATOR.'Programs'.DIRECTORY_SEPARATOR.'Python'.DIRECTORY_SEPARATOR.'Python313'.DIRECTORY_SEPARATOR.'Lib'.DIRECTORY_SEPARATOR.'site-packages'.DIRECTORY_SEPARATOR.'certifi'.DIRECTORY_SEPARATOR.'cacert.pem',
            ];
            foreach ($candidates as $cand) {
                if (is_file($cand)) {
                    $bundle = $cand;
                    break;
                }
            }
        }

        if ($bundle && is_file($bundle)) {
            Http::globalOptions(['verify' => $bundle]);
        }
    }

    /**
     * Authentication, rate-limit and audit defaults from docs/design/auth-and-ai-governance.md.
     */
    /**
     * APP_FORCE_URL: build every URL from APP_URL rather than the incoming request, for a reverse
     * proxy that rewrites Host to its upstream (see config/app.php `force_url`).
     */
    public function applyForcedRootUrl(): void
    {
        if (! config('app.force_url')) {
            return;
        }
        $root = rtrim((string) config('app.url'), '/');
        URL::forceRootUrl($root);
        if (str_starts_with($root, 'https://')) {
            URL::forceScheme('https');
        }
    }

    private function bootSecurityBaseline(): void
    {
        // AUTHN-01..03: length over composition, no rotation, breached-password check (NIST SP 800-63B-4).
        // 15 characters while password is the only factor; drops to 8 only once 2FA exists.
        Password::defaults(fn () => Password::min(15)->uncompromised());

        // ING-06: per token, plus a per-IP ceiling so rotating made-up tokens does not bypass it.
        // Requests without a Bearer token are only IP-limited so unauthenticated floods return 401
        // instead of exhausting a shared empty-token bucket with 429.
        RateLimiter::for('ingest', function (Request $request) {
            $ipLimit = Limit::perMinute((int) config('agent.ingest.per_ip_per_minute', 120))
                ->by('ingest-ip:'.$request->ip());
            $bearer = (string) $request->bearerToken();
            if ($bearer === '') {
                return [$ipLimit];
            }

            return [
                Limit::perMinute((int) config('agent.ingest.per_token_per_minute', 60))
                    ->by('ingest-token:'.hash('sha256', $bearer)),
                $ipLimit,
            ];
        });

        // APR-01 / #57: per-alert resolve throttle so batch-approving across alerts is not blocked,
        // while ActionApprovalController enforces a strict per-user failed password-guess limit.
        RateLimiter::for('action-resolve', function (Request $request) {
            $userId = (string) ($request->user()?->getAuthIdentifier() ?? $request->ip());
            $alertId = (string) $request->route('alert_id', 'unknown');

            return [
                Limit::perMinute(10)->by("action-resolve:{$userId}:{$alertId}"),
                Limit::perMinute(30)->by("action-resolve-user:{$userId}"),
            ];
        });

        // AUD-01: authentication events. Credentials never reach the log (Audit scrubs secret-like keys).
        Event::listen(Login::class, fn (Login $e) => Audit::record('auth.login.succeeded', (int) $e->user->getAuthIdentifier()));
        Event::listen(Failed::class, fn (Failed $e) => Audit::record(
            'auth.login.failed',
            $e->user ? (int) $e->user->getAuthIdentifier() : null,
            'anonymous',
            null,
            ['email' => $e->credentials['email'] ?? null],
        ));
        Event::listen(Lockout::class, fn (Lockout $e) => Audit::record(
            'auth.login.locked_out', null, 'anonymous', null, ['email' => $e->request->input('email')],
        ));
        Event::listen(Logout::class, fn (Logout $e) => $e->user
            ? Audit::record('auth.logout', (int) $e->user->getAuthIdentifier())
            : null);
        Event::listen(Registered::class, fn (Registered $e) => Audit::record('auth.registered', (int) $e->user->getAuthIdentifier()));
        Event::listen(Verified::class, fn (Verified $e) => Audit::record('auth.email.verified', (int) $e->user->getAuthIdentifier()));
        Event::listen(PasswordReset::class, fn (PasswordReset $e) => Audit::record('auth.password.reset', (int) $e->user->getAuthIdentifier()));
    }
}
