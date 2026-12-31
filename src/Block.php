<?php

declare(strict_types=1);

namespace Blackwall\Blackwall;

final readonly class Block
{
    /**
     * @param  string  $client  Such as "ip:203.0.113.7" or "session:" and a fingerprint.
     * @param  int  $expiresAt  A UNIX timestamp.
     * @param  string|null  $incident  Shared by blocks made for the same request, so they can be lifted together.
     */
    public function __construct(
        public string $client,
        public string $reason,
        public int $expiresAt,
        public ?string $incident = null,
    ) {}
}
