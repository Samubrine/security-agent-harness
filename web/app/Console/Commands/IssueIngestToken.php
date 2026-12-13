<?php

namespace App\Console\Commands;

use App\Models\IngestToken;
use App\Models\Server;
use App\Models\User;
use App\Support\Audit;
use Illuminate\Console\Command;

/**
 * Issue the per-server Bearer token and HMAC signing secret a Layer 1 collector uses for
 * POST /api/v1/alerts/ingest (ING-01, ING-02). Both values are shown once and never stored in
 * plaintext, so this is the only moment they can be copied.
 */
class IssueIngestToken extends Command
{
    protected $signature = 'aegis:ingest-token
        {email : Email of the account that owns the server}
        {alias : Scope alias of the server, e.g. lab-web-01}
        {--name=default : Label for the token, e.g. the collector host}';

    protected $description = 'Issue an ingest token and HMAC secret for one server (shown once)';

    public function handle(): int
    {
        $user = User::where('email', $this->argument('email'))->first();
        if ($user === null) {
            $this->error('No account with that email.');

            return self::FAILURE;
        }

        $server = Server::whereBelongsTo($user)->where('alias', $this->argument('alias'))->first();
        if ($server === null) {
            $this->error("That account has no server with alias `{$this->argument('alias')}`. Register it first (aegis:server-register).");

            return self::FAILURE;
        }

        [$token, $plainToken, $plainSecret] = IngestToken::issue($server, (string) $this->option('name'));
        Audit::record('ingest_token.issued', $user->id, 'system', $token, ['server_alias' => $server->alias]);

        $this->info("Ingest token #{$token->id} issued for {$server->alias}. Copy both values now; they are not shown again.");
        $this->newLine();
        $this->line('AEGIS_INGEST_TOKEN='.$plainToken);
        $this->line('AEGIS_INGEST_SECRET='.$plainSecret);

        return self::SUCCESS;
    }
}
