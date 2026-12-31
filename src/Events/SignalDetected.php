<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Events;

use Blackwall\Blackwall\Enums\Signal;

/**
 * Sent for every strong or weak sign, even from a client that is already blocked, so use it to count. For alerts, listen
 * for SuspiciousActivityDetected, which is held back to once a minute.
 */
final readonly class SignalDetected
{
    /**
     * @param  string|null  $ip  The visitor's address. Null when the application could not tell.
     * @param  array<string, mixed>  $context
     * @param  bool  $alreadyBlocked  True when an earlier sign had already blocked this client.
     */
    public function __construct(
        public Signal $signal,
        public ?string $ip,
        public array $context,
        public bool $alreadyBlocked = false,
    ) {}
}
