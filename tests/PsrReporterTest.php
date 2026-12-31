<?php

declare(strict_types=1);

use Blackwall\Blackwall\Enums\Signal;
use Blackwall\Blackwall\Events\ClientBlocked;
use Blackwall\Blackwall\Events\SignalDetected;
use Blackwall\Blackwall\Events\SuspiciousActivityDetected;
use Blackwall\Blackwall\Exceptions\Misconfigured;
use Blackwall\Blackwall\Reporters\PsrReporter;
use Blackwall\Blackwall\Tests\RecordingLogger;
use Psr\EventDispatcher\EventDispatcherInterface;

it('logs what it finds and passes it to the dispatcher', function (): void {
    $logger = new RecordingLogger;
    $dispatcher = new class implements EventDispatcherInterface
    {
        /** @var list<object> */
        public array $events = [];

        public function dispatch(object $event): object
        {
            return $this->events[] = $event;
        }
    };
    $reporter = new PsrReporter($logger, $dispatcher);

    $reporter->report($found = new SuspiciousActivityDetected(Signal::Honeypot, '8.8.4.4', ['path' => '/.env']));
    $reporter->report($blocked = new ClientBlocked('ip:8.8.4.4', '8.8.4.4', Signal::Honeypot));
    $reporter->report($counted = new SignalDetected(Signal::Honeypot, '8.8.4.4', []));
    $reporter->failed($failure = new RuntimeException('Store is down'));

    expect($logger->lines)->toBe([
        ['warning', 'Blackwall: suspicious activity', ['signal' => 'honeypot', 'ip' => '8.8.4.4', 'path' => '/.env']],
        ['warning', 'Blackwall: client blocked', ['signal' => 'honeypot', 'ip' => '8.8.4.4']],
        ['error', 'Blackwall failed, so a request was not fully checked', ['exception' => $failure]],
    ])->and($dispatcher->events)->toBe([$found, $blocked, $counted]);
});

it('logs a web shell key as loudly as told', function (bool|string $alert, array $levels): void {
    $logger = new RecordingLogger;

    new PsrReporter($logger, breachAlert: $alert)->report(new SuspiciousActivityDetected(Signal::WebShellKey, '8.8.4.4', []));

    expect(array_column($logger->lines, 0))->toBe($levels);
})->with([[true, ['critical']], ['critical', ['critical']], ['error', ['error']], ['warn', ['warning']], [false, []]]);

it('rejects a loudness it does not know', function (): void {
    new PsrReporter(new RecordingLogger, breachAlert: 'loud');
})->throws(Misconfigured::class);
