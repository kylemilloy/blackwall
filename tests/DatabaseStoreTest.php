<?php

declare(strict_types=1);

use Blackwall\Blackwall\Stores\DatabaseStore;

it('counts within a window that later calls do not extend, then clears up', function (): void {
    $now = time();
    $pdo = new PDO('sqlite::memory:');
    $store = new DatabaseStore(fn (): PDO => $pdo, now: function () use (&$now): int {
        return $now;
    });
    $store->createTable();

    $rows = function () use ($pdo): int {
        $statement = $pdo->prepare('SELECT COUNT(*) FROM blackwall_counters');
        $statement->execute();

        return (int) $statement->fetchColumn();
    };

    expect($store->increment('hits', 2, 60))->toBe(2);
    $now += 59;
    expect($store->increment('hits', 3, 60))->toBe(5)
        ->and($store->add('hits', 60))->toBeFalse()
        ->and($store->add('current', 60))->toBeTrue();
    $now += 1;
    expect($store->count('hits'))->toBe(0)
        ->and($rows())->toBe(2);

    $store->prune();
    expect($rows())->toBe(1)
        ->and($store->has('current'))->toBeTrue()
        ->and($store->add('hits', 60))->toBeTrue();
});

it('counts every one of several simultaneous requests', function (): void {
    $file = (string) tempnam(sys_get_temp_dir(), 'blackwall-');
    $store = new DatabaseStore(fn (): PDO => new PDO("sqlite:{$file}"));
    $store->createTable();

    $script = 'require $argv[1]; $pdo = new PDO("sqlite:".$argv[2]); $store = new '.DatabaseStore::class.'(fn () => $pdo); for ($i = 0; $i < 50; $i++) { $store->increment("hits", 1, 60); }';
    $processes = array_map(
        fn (): mixed => proc_open([PHP_BINARY, '-r', $script, __DIR__.'/../vendor/autoload.php', $file], [], $pipes),
        range(1, 5),
    );

    expect(array_map(fn (mixed $process): int => is_resource($process) ? proc_close($process) : -1, $processes))->toBe([0, 0, 0, 0, 0])
        ->and($store->count('hits'))->toBe(250);

    unlink($file);
});
