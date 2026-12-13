<?php

use Illuminate\Foundation\Inspiring;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Schedule;

Artisan::command('inspire', function () {
    $this->comment(Inspiring::quote());
})->purpose('Display an inspiring quote');

// OWN-05: re-verify external server ownership every 30 days; failures drop the server from active scope.
// Run via `php artisan schedule:work` in development or `* * * * * cd /path/to/web && php artisan schedule:run` in production.
Schedule::command('aegis:servers-reverify')->daily();

// #60: reap stale executing/rolling_back claims left behind if a queue worker is hard-killed.
Schedule::command('aegis:approvals-reap-stale')->everyFiveMinutes();
