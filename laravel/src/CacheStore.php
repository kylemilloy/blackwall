<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Laravel;

use Blackwall\Blackwall\Contracts\Store;
use Blackwall\Blackwall\Exceptions\Misconfigured;
use Blackwall\Blackwall\Support\Database;
use Closure;
use Illuminate\Contracts\Cache\Repository;
use InvalidArgumentException;
use PDOException;
use RuntimeException;
use Throwable;

/**
 * Uses the cache driver's own increment, which is atomic on shared stores such as Redis.
 * The cache is opened on first use, so a broken one is handled like any other failure.
 */
final readonly class CacheStore implements Store
{
    /** A missing Redis client, a wrong Redis password, and a cache directory this user cannot write to. */
    private const string SETUP_MESSAGES = '/^Class "[^"]+" not found$|^(?:WRONGPASS|NOAUTH|NOPERM)\b|Permission denied/';

    /**
     * @param  Closure(): Repository  $cache
     */
    public function __construct(
        private Closure $cache,
        private string $prefix = '',
    ) {}

    public function add(string $key, int $seconds): bool
    {
        if ($this->run(fn (Repository $cache): bool => $cache->add($this->name($key), 1, $seconds))) {
            return true;
        }

        return $this->has($key) ? false : throw $this->failed();
    }

    public function increment(string $key, int $by, int $seconds): int
    {
        return $this->run(function (Repository $cache) use ($key, $by, $seconds): int {
            $name = $this->name($key);
            $added = $cache->add($name, 0, $seconds);
            $count = $cache->increment($name, $by);

            if (! is_int($count)) {
                throw $this->failed();
            }

            // The key expired between the two calls, so the driver recreated it without a lifetime.
            if (! $added && $count === $by) {
                // Laravel 12 has no touch(), and there a simultaneous request may be lost.
                method_exists($cache, 'touch') // @phpstan-ignore function.alreadyNarrowedType
                    ? $cache->touch($name, $seconds)
                    : $cache->put($name, $count, $seconds);
            }

            return $count;
        });
    }

    public function count(string $key): int
    {
        $count = $this->run(fn (Repository $cache): mixed => $cache->get($this->name($key), 0));

        return is_numeric($count) ? (int) $count : 0;
    }

    public function has(string $key): bool
    {
        return $this->run(fn (Repository $cache): bool => $cache->has($this->name($key)));
    }

    public function forget(string $key): void
    {
        $this->run(fn (Repository $cache): bool => $cache->forget($this->name($key)));
    }

    /**
     * Tells a cache that is set up wrongly from one that is down.
     *
     * @template TResult
     *
     * @param  Closure(Repository): TResult  $use
     * @return TResult
     */
    private function run(Closure $use): mixed
    {
        try {
            return $use(($this->cache)());
        } catch (Throwable $throwable) {
            $isSetupError = $throwable instanceof InvalidArgumentException
                || ($throwable instanceof PDOException && Database::isSetupError($throwable))
                || preg_match(self::SETUP_MESSAGES, $throwable->getMessage()) === 1;

            throw $isSetupError
                ? new Misconfigured("Blackwall cannot use its cache: {$throwable->getMessage()}", previous: $throwable)
                : $throwable;
        }
    }

    /**
     * Some stores, such as Memcached, return false when they are down instead of throwing.
     */
    private function failed(): RuntimeException
    {
        return new RuntimeException('Blackwall could not write to its cache.');
    }

    private function name(string $key): string
    {
        return $this->prefix.$key;
    }
}
