<?php

namespace App\Services\Chat;

use RuntimeException;

class ChatBusyException extends RuntimeException
{
    public function __construct()
    {
        parent::__construct('The previous message in this conversation is still being answered. Wait for it to finish.');
    }
}
