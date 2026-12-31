<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Support;

final class FieldNames
{
    /**
     * Finds the fields at any depth and in any casing, so `user[isAdmin]` matches `is_admin`.
     *
     * @param  list<string>  $fields
     * @param  array<array-key, mixed>  $input
     * @return list<string>
     */
    public static function find(array $fields, array $input): array
    {
        $sent = self::collect($input);

        return array_values(array_filter($fields, fn (string $field): bool => isset($sent[self::normalize($field)])));
    }

    /**
     * @param  array<array-key, mixed>  $input
     * @return array<array-key, true>
     */
    private static function collect(array $input): array
    {
        $names = [];

        foreach ($input as $key => $value) {
            foreach (explode('.', (string) $key) as $segment) {
                $names[self::normalize($segment)] = true;
            }

            if (is_array($value)) {
                $names += self::collect($value);
            }
        }

        return $names;
    }

    private static function normalize(string $field): string
    {
        return strtolower(str_replace(['_', '-'], '', $field));
    }
}
