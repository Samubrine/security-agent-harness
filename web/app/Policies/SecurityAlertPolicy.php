<?php

namespace App\Policies;

use App\Models\SecurityAlert;
use App\Models\User;

class SecurityAlertPolicy
{
    public function view(User $user, SecurityAlert $alert): bool
    {
        return $alert->user_id !== null && (int) $alert->user_id === (int) $user->id;
    }

    public function resolve(User $user, SecurityAlert $alert): bool
    {
        return $alert->user_id !== null && (int) $alert->user_id === (int) $user->id;
    }
}
