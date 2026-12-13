<?php

namespace App\Policies;

use App\Models\AuditLog;
use App\Models\User;

class AuditLogPolicy
{
    public function viewAny(User $user): bool
    {
        return $user->id !== null;
    }

    public function view(User $user, AuditLog $log): bool
    {
        return $log->user_id !== null && (int) $log->user_id === (int) $user->id;
    }
}
