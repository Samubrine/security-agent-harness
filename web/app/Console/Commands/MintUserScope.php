<?php

namespace App\Console\Commands;

use App\Models\User;
use App\Security\ScopeMinter;
use Illuminate\Console\Command;

/**
 * Mint or refresh a user's Ed25519-signed scope from their currently verified servers (OWN-03).
 */
class MintUserScope extends Command
{
    protected $signature = 'aegis:scope-mint {email : Email of the owning account}';

    protected $description = 'Mint an Ed25519-signed harness scope for an account from its verified servers';

    public function handle(ScopeMinter $minter): int
    {
        $user = User::where('email', $this->argument('email'))->first();
        if ($user === null) {
            $this->error('No account with that email.');

            return self::FAILURE;
        }

        $path = $minter->mintForUser($user);
        $this->info("Signed scope minted at {$path}");

        return self::SUCCESS;
    }
}
