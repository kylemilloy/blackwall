<?php

declare(strict_types=1);

use Blackwall\Blackwall\Drivers\CacheDriver;
use Blackwall\Blackwall\Stores\Psr16Store;
use Blackwall\Blackwall\Tests\RecordingReporter;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Cache\Psr16Cache;

it('counts within a window that later calls do not extend', function (): void {
    $now = time();
    $store = new Psr16Store(new Psr16Cache(new ArrayAdapter), function () use (&$now): int {
        return $now;
    });

    expect($store->increment('hits', 2, 60))->toBe(2);
    $now += 59;
    expect($store->increment('hits', 3, 60))->toBe(5)
        ->and($store->count('hits'))->toBe(5);
    $now += 1;
    expect($store->count('hits'))->toBe(0)
        ->and($store->add('hits', 60))->toBeTrue()
        ->and($store->add('hits', 60))->toBeFalse();
});

it('accepts the keys Blackwall uses for IPv6 clients', function (): void {
    $blackwall = blackwall($reporter = new RecordingReporter, driver: new CacheDriver(new Psr16Store(new Psr16Cache(new ArrayAdapter))));
    $blackwall->refuses(makeVisit(ip: '2606:4700:1:1::1', userAgent: 'artex'));

    expect($blackwall->refuses(makeVisit(ip: '2606:4700:1:1::2')))->toBeTrue()
        ->and($reporter->failures)->toBeEmpty();
});
