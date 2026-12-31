<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Laravel;

use Blackwall\Blackwall\Contracts\Reporter;
use Blackwall\Blackwall\Events\ClientBlocked;
use Blackwall\Blackwall\Events\SignalDetected;
use Blackwall\Blackwall\Events\SuspiciousActivityDetected;
use Blackwall\Blackwall\Reporters\PsrReporter;
use Illuminate\Contracts\Events\Dispatcher;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Laravel's dispatcher is not a PSR-14 one, so events are dispatched here instead of by PsrReporter.
 */
final readonly class EventReporter implements Reporter
{
    private PsrReporter $log;

    public function __construct(LoggerInterface $logger, private Dispatcher $events, bool|string $breachAlert = true)
    {
        $this->log = new PsrReporter($logger, breachAlert: $breachAlert);
    }

    public function report(SuspiciousActivityDetected|ClientBlocked|SignalDetected $event): void
    {
        $this->log->report($event);
        $this->events->dispatch($event);
    }

    public function failed(Throwable $throwable): void
    {
        try {
            report($throwable);
        } catch (Throwable) {
            error_log("Blackwall failed and could not log it: {$throwable->getMessage()}");
        }
    }
}
