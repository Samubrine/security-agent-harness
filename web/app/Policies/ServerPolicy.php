<?php

namespace App\Policies;

use App\Models\Server;
use App\Models\User;

class ServerPolicy
{
    public function view(User $user, Server $server): bool
    {
        return $server->user_id !== null && (int) $server->user_id === (int) $user->id;
    }

    public function update(User $user, Server $server): bool
    {
        return $server->user_id !== null && (int) $server->user_id === (int) $user->id;
    }

    public function delete(User $user, Server $server): bool
    {
        return $server->user_id !== null && (int) $server->user_id === (int) $user->id;
    }
}
