<?php

namespace App\Console\Commands;

use App\Models\IngestToken;
use App\Support\Audit;
use Illuminate\Console\Command;

/**
 * Revoke an ingest token (ING-07). Its HMAC secret stops working with it.
 */
class RevokeIngestToken extends Command
{
    protected $signature = 'aegis:ingest-token-revoke {id : Token id printed when it was issued}';

    protected $description = 'Revoke an ingest token and its signing secret';

    public function handle(): int
    {
        $token = IngestToken::find($this->argument('id'));
        if ($token === null) {
            $this->error('No ingest token with that id.');

            return self::FAILURE;
        }
        if (! $token->isActive()) {
            $this->info("Ingest token #{$token->id} was already revoked.");

            return self::SUCCESS;
        }

        $token->revoke();
        Audit::record('ingest_token.revoked', $token->user_id, 'system', $token);
        $this->info("Ingest token #{$token->id} revoked.");

        return self::SUCCESS;
    }
}
