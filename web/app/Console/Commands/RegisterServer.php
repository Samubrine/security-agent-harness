<?php

namespace App\Console\Commands;

use App\Models\Server;
use App\Models\User;
use App\Support\Audit;
use Illuminate\Console\Command;

/**
 * Register a server for an account so a collector can be issued an ingest token for it.
 *
 * The server starts *unverified* (OWN-04): alerts from it are accepted and analysed from logs,
 * but it gains no active-scan authority until ownership verification (#10) marks it verified.
 */
class RegisterServer extends Command
{
    protected $signature = 'aegis:server-register
        {email : Email of the owning account}
        {alias : Scope alias, e.g. lab-web-01}
        {address : IP address or host name}
        {--name= : Display name (defaults to the alias)}
        {--kind=external : external or docker_local}';

    protected $description = 'Register an unverified server for an account';

    public function handle(): int
    {
        $user = User::where('email', $this->argument('email'))->first();
        if ($user === null) {
            $this->error('No account with that email.');

            return self::FAILURE;
        }

        $alias = (string) $this->argument('alias');
        if (! preg_match('/^[A-Za-z0-9._-]{1,64}$/', $alias)) {
            $this->error('Alias may only contain letters, digits, dot, dash and underscore (max 64).');

            return self::FAILURE;
        }
        if (! in_array($this->option('kind'), ['external', 'docker_local'], true)) {
            $this->error('Kind must be external or docker_local.');

            return self::FAILURE;
        }
        if (Server::whereBelongsTo($user)->where('alias', $alias)->exists()) {
            $this->error("That account already has a server with alias `{$alias}`.");

            return self::FAILURE;
        }

        $server = Server::create([
            'user_id' => $user->id,
            'name' => $this->option('name') ?: $alias,
            'alias' => $alias,
            'address' => (string) $this->argument('address'),
            'kind' => $this->option('kind'),
            'verification_status' => 'unverified',
            'verification_method' => 'owner_statement',
        ]);
        Audit::record('server.registered', $user->id, 'system', $server, ['alias' => $alias, 'verified' => false]);

        $this->info("Server `{$alias}` registered as unverified (log analysis only until verified).");

        return self::SUCCESS;
    }
}
