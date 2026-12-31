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
        $host = self::withoutZone(rawurldecode(self::withoutZone($host)));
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

    /**
     * True for a plain name or an address, once normalized. HTTP clients disagree about anything else, so what is checked
     * may not be what is called.
     */
    public static function isWellFormed(string $normalized): bool
    {
        return preg_match('/\A[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\z/', $normalized) === 1
            || filter_var($normalized, FILTER_VALIDATE_IP) !== false;
    }

    /**
     * The zone of an IPv6 address, as in "fe80::1%eth0", does not change which address it is. The whole host has to be
     * one, or "::1%.evil.com" would pass for "::1".
     */
    private static function withoutZone(string $host): string
    {
        return preg_match('/\A\[?([0-9a-f:.]+)%[0-9a-z_-]+\]?\z/i', $host, $match) === 1
            && filter_var($match[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false ? $match[1] : $host;
    }
}
