<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Laravel;

use Blackwall\Blackwall\Exceptions\Misconfigured;

/**
 * Reads settings that may be left empty, which Laravel's typed config methods do not allow.
 */
final class Config
{
    public static function text(string $key): ?string
    {
        $value = config($key);

        throw_unless($value === null || is_string($value), Misconfigured::class, "Blackwall: {$key} must be text or null.");

        return $value;
    }
}
