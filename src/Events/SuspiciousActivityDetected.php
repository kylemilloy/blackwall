<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Events;

use Blackwall\Blackwall\Enums\Signal;

/**
 * Sent at most once a minute per client and signal, so a burst does not become a flood of alerts.
 */
final readonly class SuspiciousActivityDetected
{
    /**
     * @param  array<string, mixed>  $context
     */
    public function __construct(
        public Signal $signal,
        public ?string $ip,
        public array $context,
    ) {}
}
