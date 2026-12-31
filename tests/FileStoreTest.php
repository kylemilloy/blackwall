<?php

declare(strict_types=1);

use Blackwall\Blackwall\Stores\FileStore;

function counterDirectory(): string
{
    return sys_get_temp_dir().'/blackwall-'.bin2hex(random_bytes(6));
}

it('counts within a window that later calls do not extend, then clears up', function (): void {
    $directory = counterDirectory();
    $now = time();
    $store = new FileStore($directory, function () use (&$now): int {
        return $now;
    });

    expect($store->increment('hits', 2, 60))->toBe(2);
    $now += 59;
    expect($store->increment('hits', 3, 60))->toBe(5)
        ->and($store->add('hits', 60))->toBeFalse()
        ->and($store->add('current', 60))->toBeTrue();
    $now += 1;
    expect($store->count('hits'))->toBe(0);

    $store->prune();
    expect(glob($directory.'/*'))->toHaveCount(1)
        ->and($store->has('current'))->toBeTrue()
        ->and($store->add('hits', 60))->toBeTrue();
});

it('counts every one of several simultaneous requests', function (): void {
    $directory = counterDirectory();
    $script = 'require $argv[1]; $store = new '.FileStore::class.'($argv[2]); for ($i = 0; $i < 200; $i++) { $store->increment("hits", 1, 60); }';
    $processes = array_map(
        fn (): mixed => proc_open([PHP_BINARY, '-r', $script, __DIR__.'/../vendor/autoload.php', $directory], [], $pipes),
        range(1, 5),
    );

    expect(array_map(fn (mixed $process): int => is_resource($process) ? proc_close($process) : -1, $processes))->toBe([0, 0, 0, 0, 0])
        ->and(new FileStore($directory)->count('hits'))->toBe(1000);
});
