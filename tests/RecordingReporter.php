<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Tests;

use Blackwall\Blackwall\Contracts\Reporter;
use Blackwall\Blackwall\Enums\Signal;
use Blackwall\Blackwall\Events\ClientBlocked;
use Blackwall\Blackwall\Events\SignalDetected;
use Blackwall\Blackwall\Events\SuspiciousActivityDetected;
use Throwable;

final class RecordingReporter implements Reporter
{
    /** @var list<SuspiciousActivityDetected|ClientBlocked> */
    public array $events = [];

    /** @var list<SignalDetected> Kept apart, because they repeat what the others say. */
    public array $hits = [];

    /** @var list<Throwable> */
    public array $failures = [];

    /**
     * @param  bool  $expectsFailures  Blackwall fails open, so a test that does not expect it must hear about it.
     */
    public function __construct(private readonly bool $expectsFailures = false) {}

    public function report(SuspiciousActivityDetected|ClientBlocked|SignalDetected $event): void
    {
        if ($event instanceof SignalDetected) {
            $this->hits[] = $event;

            return;
        }

        $this->events[] = $event;
    }

    public function failed(Throwable $throwable): void
    {
        if (! $this->expectsFailures) {
            throw $throwable;
        }

        $this->failures[] = $throwable;
    }

    /**
     * @return list<Signal>
     */
    public function signals(): array
    {
        return array_column(array_filter($this->events, fn (object $event): bool => $event instanceof SuspiciousActivityDetected), 'signal');
    }

    /**
     * @return list<ClientBlocked>
     */
    public function blocks(): array
    {
        return array_values(array_filter($this->events, fn (object $event): bool => $event instanceof ClientBlocked));
    }
}
