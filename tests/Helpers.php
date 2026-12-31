<?php

declare(strict_types=1);

use Blackwall\Blackwall\Blackwall;
use Blackwall\Blackwall\Contracts\Driver;
use Blackwall\Blackwall\Drivers\CacheDriver;
use Blackwall\Blackwall\Settings;
use Blackwall\Blackwall\Stores\InMemoryStore;
use Blackwall\Blackwall\Tests\RecordingReporter;
use Blackwall\Blackwall\Visit;

// Public addresses: private and documentation ranges are never blocked.
const VISITOR = '8.8.4.4';
const OTHER_VISITOR = '9.9.9.9';

function blackwall(RecordingReporter $reporter, ?Settings $settings = null, ?Driver $driver = null): Blackwall
{
    return new Blackwall($driver ?? new CacheDriver(new InMemoryStore), $reporter, $settings ?? new Settings);
}

/**
 * @param  array<array-key, mixed>  $input
 * @param  array<array-key, mixed>  $headers
 */
function makeVisit(string $path = '/', ?string $ip = VISITOR, string $userAgent = 'Mozilla/5.0', array $input = [], array $headers = [], ?string $session = null): Visit
{
    return new Visit($ip, 'GET', $path, $userAgent, $input, array_filter($headers, is_string(...)), $session);
}
