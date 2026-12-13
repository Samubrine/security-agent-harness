<?php

use Illuminate\Foundation\Inspiring;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Schedule;

Artisan::command('inspire', function () {
    $this->comment(Inspiring::quote());
})->purpose('Display an inspiring quote');

// OWN-05: re-verify external server ownership every 30 days; failures drop the server from active scope.
Schedule::command('aegis:servers-reverify')->daily();
