<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Reporters;

use Blackwall\Blackwall\Contracts\Reporter;
use Blackwall\Blackwall\Enums\Signal;
use Blackwall\Blackwall\Events\ClientBlocked;
use Blackwall\Blackwall\Events\SignalDetected;
use Blackwall\Blackwall\Events\SuspiciousActivityDetected;
use Blackwall\Blackwall\Exceptions\Misconfigured;
use Psr\EventDispatcher\EventDispatcherInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\LogLevel;
use Throwable;

final readonly class PsrReporter implements Reporter
{
    /**
     * @param  bool|string  $breachAlert  How loudly to log a web shell key: true or "critical", "error" or "warning".
     *                                    False does not log it. It blocks either way.
     */
    public function __construct(
        private LoggerInterface $logger,
        private ?EventDispatcherInterface $dispatcher = null,
        private bool|string $breachAlert = true,
    ) {
        if (is_string($breachAlert) && ! in_array($breachAlert, [LogLevel::CRITICAL, LogLevel::ERROR, LogLevel::WARNING, 'warn'], true)) {
            throw new Misconfigured('Blackwall: the breach alert must be true, false, "critical", "error" or "warning".');
        }
    }

    public function report(SuspiciousActivityDetected|ClientBlocked|SignalDetected $event): void
    {
        if (! $event instanceof SignalDetected) {
            $this->log($event);
        }

        $this->dispatcher?->dispatch($event);
    }

    public function failed(Throwable $throwable): void
    {
        try {
            $this->logger->error('Blackwall failed, so a request was not fully checked', ['exception' => $throwable]);
        } catch (Throwable) {
            error_log("Blackwall failed and could not log it: {$throwable->getMessage()}");
        }
    }

    private function log(SuspiciousActivityDetected|ClientBlocked $event): void
    {
        [$level, $message] = match (true) {
            $event instanceof ClientBlocked => [LogLevel::WARNING, 'Blackwall: client blocked'],
            $event->signal === Signal::WebShellKey => [
                match ($this->breachAlert) {
                    true => LogLevel::CRITICAL,
                    'warn' => LogLevel::WARNING,
                    default => $this->breachAlert,
                },
                'Blackwall: POSSIBLE BREACH. A visitor sent the key to a web shell that ARTEX plants on servers it has '
                .'broken into. Blocking the visitor does not remove a web shell. Check this server now.',
            ],
            default => [LogLevel::WARNING, 'Blackwall: suspicious activity'],
        };

        if ($level !== false) {
            $this->logger->log($level, $message, [
                'signal' => $event->signal->value,
                'ip' => $event->ip,
                ...($event instanceof SuspiciousActivityDetected ? $event->context : []),
            ]);
        }
    }
}
