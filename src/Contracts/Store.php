<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Contracts;

/**
 * Short-lived counters and flags. Share one store between servers, or each counts alone.
 */
interface Store
{
    /**
     * Sets a flag and returns true only when it was not already set.
     */
    public function add(string $key, int $seconds): bool;

    /**
     * Adds to a counter. Its lifetime starts at the first call and later calls do not extend it.
     */
    public function increment(string $key, int $by, int $seconds): int;

    public function count(string $key): int;

    public function has(string $key): bool;

    public function forget(string $key): void;
}
