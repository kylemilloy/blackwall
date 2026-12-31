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
        // Most patterns are plain text, and there are hundreds to check on every request.
        return array_any($patterns, fn (string $pattern): bool => str_contains($pattern, '*')
            ? preg_match('#\A'.str_replace('\*', '.*', preg_quote($pattern, '#')).'\z#is', $value) === 1
            : strcasecmp($pattern, $value) === 0);
    }
}
