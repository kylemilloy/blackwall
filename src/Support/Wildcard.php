<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Support;

final class Wildcard
{
    /**
     * @param  list<string>  $patterns  "*" stands for any characters, slashes included.
     */
    public static function matches(array $patterns, string $value): bool
    {
        return array_any($patterns, fn (string $pattern): bool => preg_match(
            '#\A'.str_replace('\*', '.*', preg_quote($pattern, '#')).'\z#is',
            $value,
        ) === 1);
    }
}
