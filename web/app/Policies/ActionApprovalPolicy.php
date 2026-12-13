<?php

namespace App\Policies;

use App\Models\ActionApproval;
use App\Models\User;

class ActionApprovalPolicy
{
    public function view(User $user, ActionApproval $approval): bool
    {
        return (int) $approval->user_id === (int) $user->id;
    }

    public function decide(User $user, ActionApproval $approval): bool
    {
        return (int) $approval->user_id === (int) $user->id;
    }
}
