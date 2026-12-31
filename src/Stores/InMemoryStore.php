<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Stores;

use Blackwall\Blackwall\Contracts\Store;
use Closure;

/**
 * Forgets everything when the process ends, so it suits tests and long-running single processes only.
 */
final class InMemoryStore implements Store
{
    /** @var array<string, array{int, int}> */
    private array $entries = [];

    /**
     * @param  (Closure(): int)|null  $now
     */
    public function __construct(private readonly ?Closure $now = null) {}

    public function add(string $key, int $seconds): bool
    {
        if ($this->has($key)) {
            return false;
        }

        $this->entries[$key] = [1, $this->now() + $seconds];

        return true;
    }

    public function increment(string $key, int $by, int $seconds): int
    {
        $expiresAt = $this->has($key) ? $this->entries[$key][1] : $this->now() + $seconds;

        $this->entries[$key] = [$this->count($key) + $by, $expiresAt];

        return $this->entries[$key][0];
    }

    public function count(string $key): int
    {
        return $this->has($key) ? $this->entries[$key][0] : 0;
    }

    public function has(string $key): bool
    {
        if (isset($this->entries[$key]) && $this->entries[$key][1] <= $this->now()) {
            unset($this->entries[$key]);
        }

        return isset($this->entries[$key]);
    }

    public function forget(string $key): void
    {
        unset($this->entries[$key]);
    }

    private function now(): int
    {
        return $this->now instanceof Closure ? ($this->now)() : time();
    }
}
