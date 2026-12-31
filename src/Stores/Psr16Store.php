<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Stores;

use Blackwall\Blackwall\Contracts\Store;
use Closure;
use Psr\SimpleCache\CacheInterface;
use RuntimeException;

/**
 * Works with any PSR-16 cache. PSR-16 cannot count atomically, so simultaneous requests may be
 * undercounted; write a Store for your cache's own increment when that matters.
 */
final readonly class Psr16Store implements Store
{
    /**
     * @param  (Closure(): int)|null  $now
     */
    public function __construct(
        private CacheInterface $cache,
        private ?Closure $now = null,
        private string $prefix = 'blackwall.',
    ) {}

    public function add(string $key, int $seconds): bool
    {
        return ! $this->has($key) && $this->write($key, 1, $this->now() + $seconds);
    }

    public function increment(string $key, int $by, int $seconds): int
    {
        [$count, $expiresAt] = $this->read($key) ?? [0, $this->now() + $seconds];

        $this->write($key, $count + $by, $expiresAt);

        return $count + $by;
    }

    public function count(string $key): int
    {
        return $this->read($key)[0] ?? 0;
    }

    public function has(string $key): bool
    {
        return $this->read($key) !== null;
    }

    public function forget(string $key): void
    {
        $this->cache->delete($this->name($key));
    }

    /**
     * @return array{int, int}|null
     */
    private function read(string $key): ?array
    {
        $entry = $this->cache->get($this->name($key));

        if (! is_array($entry) || ! is_int($entry[0] ?? null) || ! is_int($entry[1] ?? null)) {
            return null;
        }

        return $entry[1] > $this->now() ? [$entry[0], $entry[1]] : null;
    }

    private function write(string $key, int $count, int $expiresAt): bool
    {
        // Many caches return false rather than throw when they are down.
        return $this->cache->set($this->name($key), [$count, $expiresAt], max(1, $expiresAt - $this->now()))
            ?: throw new RuntimeException('Blackwall cannot write to the cache.');
    }

    /**
     * PSR-16 forbids characters such as ":" and "/" that IPv6 addresses need.
     */
    private function name(string $key): string
    {
        return $this->prefix.hash('xxh128', $key);
    }

    private function now(): int
    {
        return $this->now instanceof Closure ? ($this->now)() : time();
    }
}
