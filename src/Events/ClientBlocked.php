<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Events;

use Blackwall\Blackwall\Enums\Signal;

final readonly class ClientBlocked
{
    /**
     * @param  string  $client  What was blocked: "ip:" and an address, or "session:" and a fingerprint.
     */
    public function __construct(
        public string $client,
        public ?string $ip,
        public Signal $signal,
    ) {}
}
