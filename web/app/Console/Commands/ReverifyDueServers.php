<?php

namespace App\Console\Commands;

use App\Security\ServerOwnershipVerifier;
use Illuminate\Console\Command;

/**
 * Scheduled 30-day ownership re-verification for external servers (OWN-05).
 */
class ReverifyDueServers extends Command
{
    protected $signature = 'aegis:servers-reverify';

    protected $description = 'Re-verify external servers whose 30-day ownership window has elapsed (OWN-05)';

    public function handle(ServerOwnershipVerifier $verifier): int
    {
        $checked = $verifier->reverifyDueServers();
        $this->info("Re-verified {$checked} due external server(s).");

        return self::SUCCESS;
    }
}
