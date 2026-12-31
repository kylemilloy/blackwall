<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Exceptions;

use RuntimeException;

final class OutboundRequestBlocked extends RuntimeException
{
    public static function to(string $host): self
    {
        return new self("Blackwall blocked an outbound request to [{$host}].");
    }
}
