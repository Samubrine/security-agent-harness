<?php

namespace App\Console\Commands;

use App\Models\Server;
use App\Models\User;
use App\Security\ServerOwnershipVerifier;
use Illuminate\Console\Command;
use InvalidArgumentException;

/**
 * Verify a registered server or local Docker container and auto-mint the Owner's Ed25519 scope (OWN-02..06).
 */
class VerifyServer extends Command
{
    protected $signature = 'aegis:server-verify
        {email : Email of the owning account}
        {alias : Registered server alias}
        {--local-consent : Confirm Owner consent for a local/Docker container (OWN-06)}
        {--local-http : Verify a local/Docker container via local HTTP .well-known challenge (OWN-06)}';

    protected $description = 'Verify server/container ownership and mint Ed25519-signed scope';

    public function handle(ServerOwnershipVerifier $verifier): int
    {
        $user = User::where('email', $this->argument('email'))->first();
        if ($user === null) {
            $this->error('No account with that email.');

            return self::FAILURE;
        }

        $server = Server::whereBelongsTo($user)->where('alias', (string) $this->argument('alias'))->first();
        if ($server === null) {
            $this->error('No server with that alias for this account.');

            return self::FAILURE;
        }

        try {
            if ($server->kind === 'docker_local') {
                $ok = $verifier->verifyLocalDocker(
                    $server,
                    ownerConfirmedPassword: (bool) $this->option('local-consent'),
                    useHttpChallenge: (bool) $this->option('local-http'),
                );
            } else {
                $ok = $verifier->verifyExternal($server);
            }
        } catch (InvalidArgumentException $e) {
            $this->error($e->getMessage());

            return self::FAILURE;
        }

        if (! $ok) {
            $this->error("Ownership verification failed for `{$server->alias}`.");

            return self::FAILURE;
        }

        $server->refresh();
        $this->info("Server `{$server->alias}` verified ({$server->verification_method}); Ed25519 scope minted.");

        return self::SUCCESS;
    }
}
