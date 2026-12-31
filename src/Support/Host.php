<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Support;

final class Host
{
    /**
     * Writes a host the one way it is compared, whichever way HTTP clients would accept it. "*" is left alone.
     */
    public static function normalize(string $host): string
    {
        // Only an IPv6 address has a colon, and its zone, as in "fe80::1%eth0", does not change which address it is.
        $withoutZone = fn (string $host): string => str_contains($host, ':') ? explode('%', $host, 2)[0] : $host;
        $host = $withoutZone(rawurldecode($withoutZone($host)));
        $host = rtrim(trim(strtolower($host), '[]'), '.');

        // HTTP clients read other alphabets' digits and dots as plain ones.
        if (preg_match('/[^\x00-\x7f]/', $host) === 1) {
            $labels = array_map(
                fn (string $label): string => str_contains($label, '*') ? $label : (idn_to_ascii($label) ?: $label),
                str_contains($host, '*') ? explode('.', $host) : [$host],
            );
            $host = rtrim(implode('.', $labels), '.');
        }

        return IpAddress::fromHost($host)->value ?? $host;
    }
}
