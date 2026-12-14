<?php

namespace App\Policies;

use App\Models\InvestigationRun;
use App\Models\User;

class InvestigationRunPolicy
{
    public function viewAny(User $user): bool
    {
        return $user->id !== null;
    }

    public function view(User $user, InvestigationRun $run): bool
    {
        return $run->user_id !== null && (int) $run->user_id === (int) $user->id;
    }
}
