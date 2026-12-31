<?php

declare(strict_types=1);

use Blackwall\Blackwall\Block;
use Blackwall\Blackwall\Blocklists\DatabaseBlocklist;
use Blackwall\Blackwall\Contracts\Driver;
use Blackwall\Blackwall\Contracts\ListsBlocks;
use Blackwall\Blackwall\Drivers\CacheDriver;
use Blackwall\Blackwall\Drivers\DatabaseDriver;
use Blackwall\Blackwall\Drivers\FileDriver;
use Blackwall\Blackwall\Exceptions\Misconfigured;
use Blackwall\Blackwall\Stores\InMemoryStore;
use Blackwall\Blackwall\Tests\RecordingReporter;

function driver(string $name): Driver
{
    if ($name === 'cache') {
        return new CacheDriver(new InMemoryStore);
    }

    if ($name === 'file') {
        return new FileDriver(sys_get_temp_dir().'/blackwall-'.bin2hex(random_bytes(6)));
    }

    $pdo = new PDO('sqlite::memory:');
    $driver = new DatabaseDriver(fn (): PDO => $pdo);
    $driver->createTables();

    return $driver;
}

it('remembers a client until it is removed', function (string $driver): void {
    $blocklist = driver($driver)->blocklist();
    $blocklist->add(new Block('ip:2606:4700:1:1::/64', 'honeypot', time() + 60));
    $blocklist->add(new Block('ip:2606:4700:1:1::/64', 'honeypot', time() + 60));

    expect($blocklist->contains('session:abc', 'ip:2606:4700:1:1::/64'))->toBeTrue()
        ->and($blocklist->contains('ip:8.8.4.4'))->toBeFalse()
        ->and($blocklist->contains())->toBeFalse();

    $blocklist->remove('ip:2606:4700:1:1::/64');
    expect($blocklist->contains('ip:2606:4700:1:1::/64'))->toBeFalse();
})->with(['cache', 'database', 'file']);

it('drops expired blocks', function (string $driver): void {
    $blocklist = driver($driver)->blocklist();
    $blocklist->add(new Block('ip:8.8.4.4', 'honeypot', time() - 1));
    $blocklist->add(new Block('ip:9.9.9.9', 'honeypot', time() + 60));

    expect($blocklist->contains('ip:8.8.4.4'))->toBeFalse()
        ->and($blocklist instanceof ListsBlocks ? array_column($blocklist->all(), 'client') : null)->toBe(['ip:9.9.9.9']);
})->with(['database', 'file']);

it('keeps out a client that another process blocked', function (string $driver): void {
    $storage = driver($driver);
    blackwall(new RecordingReporter, driver: $storage)->refuses(makeVisit('/.env'));

    expect(blackwall(new RecordingReporter, driver: $storage)->refuses(makeVisit()))->toBeTrue();
})->with(['database', 'file']);

it('forgets the signs against a client it unblocks', function (string $driver): void {
    $blackwall = blackwall(new RecordingReporter, driver: driver($driver));
    $callback = makeVisit('/callback', input: ['code' => 'AAAA', 'state' => 'notvalidb64!!']);

    expect($blackwall->refuses(makeVisit(userAgent: 'recon-audit')))->toBeFalse()
        ->and($blackwall->refuses($callback))->toBeTrue();

    $blackwall->unblock(VISITOR);
    expect($blackwall->refuses(makeVisit()))->toBeFalse()
        ->and($blackwall->refuses(makeVisit(userAgent: 'recon-audit')))->toBeFalse();
})->with(['cache', 'database', 'file']);

it('copes with another request blocking the same client first', function (): void {
    $pdo = new PDO('sqlite::memory:');
    new DatabaseBlocklist(fn (): PDO => $pdo)->createTable();
    $calls = 0;

    // The other request's row lands between this one's delete and insert.
    $blocklist = new DatabaseBlocklist(function () use ($pdo, &$calls): PDO {
        if (++$calls === 2) {
            $pdo->exec("INSERT INTO blackwall_blocks (client, reason, expires_at) VALUES ('ip:8.8.4.4', 'honeypot', ".(time() + 60).')');
        }

        return $pdo;
    });
    $blocklist->add(new Block('ip:8.8.4.4', 'honeypot', time() + 60));

    expect($blocklist->contains('ip:8.8.4.4'))->toBeTrue()
        ->and($blocklist->all())->toHaveCount(1);
});

it('refuses to run when it is set up wrongly', function (Driver $driver): void {
    $blackwall = blackwall($reporter = new RecordingReporter, driver: $driver);

    expect(fn (): bool => $blackwall->refuses(makeVisit()))->toThrow(Misconfigured::class)
        ->and($reporter->failures)->toBeEmpty();
})->with([
    'tables not created' => function (): Driver {
        $pdo = new PDO('sqlite::memory:');

        return new DatabaseDriver(fn (): PDO => $pdo);
    },
    'a file where the directory should be' => function (): Driver {
        $directory = sys_get_temp_dir().'/blackwall-'.bin2hex(random_bytes(6));
        mkdir($directory);
        touch("{$directory}/blocks");

        return new FileDriver($directory);
    },
]);

it('only calls a database set up wrongly when it is', function (string $state, int $code, bool $isSetUpWrongly, string $message = 'Database error'): void {
    $exception = new PDOException($message);
    $exception->errorInfo = [$state, $code, 'Database error'];

    $blocklist = new DatabaseBlocklist(fn (): PDO => throw $exception);

    expect(fn (): bool => $blocklist->contains('ip:8.8.4.4'))->toThrow($isSetUpWrongly ? Misconfigured::class : PDOException::class);
})->with([
    'MySQL missing table' => ['42S02', 1146, true],
    'MySQL wrong password' => ['HY000', 1045, true],
    'PostgreSQL missing table' => ['42P01', 7, true],
    'PostgreSQL wrong password' => ['08006', 7, true, 'FATAL:  password authentication failed for user "app"'],
    'PostgreSQL is down' => ['08006', 7, false, 'connection to server failed: Connection refused'],
    'no PDO driver' => ['', 0, true, 'could not find driver'],
    'MySQL too many connections' => ['42000', 1203, false],
    'MySQL is down' => ['HY000', 2002, false],
]);

it('reconnects once when the connection was lost', function (): void {
    $pdo = new PDO('sqlite::memory:');
    new DatabaseBlocklist(fn (): PDO => $pdo)->createTable();
    $blocklist = new DatabaseBlocklist(
        fn (): PDO => throw new PDOException('MySQL server has gone away'),
        reconnect: fn (PDOException $exception): PDO => $pdo,
    );
    $blocklist->add(new Block('ip:8.8.4.4', 'honeypot', time() + 60));

    expect($blocklist->contains('ip:8.8.4.4'))->toBeTrue();
});

it('lets back in everything blocked by the same request', function (string $driver): void {
    $blackwall = blackwall(new RecordingReporter, driver: driver($driver));
    $blackwall->refuses(makeVisit('/.env', session: 'theirs'));
    $blackwall->refuses(makeVisit('/.env', ip: OTHER_VISITOR, session: 'another'));

    expect($blackwall->unblock(VISITOR))->toBe(['ip:'.VISITOR, 'session:'.hash('sha256', 'theirs')])
        ->and($blackwall->refuses(makeVisit(session: 'theirs')))->toBeFalse()
        ->and($blackwall->refuses(makeVisit(ip: OTHER_VISITOR)))->toBeTrue();
})->with(['database', 'file']);

it('says so when it cannot enter the directory above or lock the list', function (string $locked, int $mode): void {
    $directory = sys_get_temp_dir().'/blackwall-'.bin2hex(random_bytes(6));
    $blocklist = new FileDriver($directory)->blocklist();
    $blocklist->add(new Block('ip:8.8.4.4', 'honeypot', time() + 60));
    chmod($directory.$locked, 0);

    try {
        expect(fn () => $blocklist->add(new Block('ip:9.9.9.9', 'honeypot', time() + 60)))->toThrow(Misconfigured::class);

        if ($locked === '') {
            expect(fn (): bool => $blocklist->contains('ip:8.8.4.4'))->toThrow(Misconfigured::class);
        }
    } finally {
        chmod($directory.$locked, $mode);
    }
})->with([['', 0750], ['/blocks/lock', 0640]])->skip(fn (): bool => function_exists('posix_geteuid') && posix_geteuid() === 0, 'Root can read anything.');

it('says so when it cannot remove a file', function (): void {
    $directory = sys_get_temp_dir().'/blackwall-'.bin2hex(random_bytes(6));
    $blocklist = new FileDriver($directory)->blocklist();
    $blocklist->add(new Block('ip:8.8.4.4', 'honeypot', time() + 60));
    chmod("{$directory}/blocks", 0550);

    try {
        expect(fn () => $blocklist->remove('ip:8.8.4.4'))->toThrow(Misconfigured::class);
    } finally {
        chmod("{$directory}/blocks", 0750);
    }
})->skip(fn (): bool => function_exists('posix_geteuid') && posix_geteuid() === 0, 'Root can write anywhere.');
