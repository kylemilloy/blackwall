<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Stores;

use Blackwall\Blackwall\Contracts\Store;
use Blackwall\Blackwall\Support\Directory;
use Closure;
use RuntimeException;

/**
 * One small file for each counter, locked while it changes so simultaneous requests are all counted.
 * Each server counts alone, so use it for a single server.
 */
final readonly class FileStore implements Store
{
    private Directory $directory;

    /**
     * @param  string  $directory  Used for nothing else, and outside the web root.
     * @param  (Closure(): int)|null  $now
     */
    public function __construct(
        string $directory,
        private ?Closure $now = null,
    ) {
        $this->directory = new Directory($directory);
    }

    public function add(string $key, int $seconds): bool
    {
        $added = $this->change($key, $seconds, fn (?int $count): ?int => $count === null ? 1 : null) !== null;

        // Now and then, so expired files do not pile up.
        if ($added && random_int(1, 1000) === 1) {
            $this->prune();
        }

        return $added;
    }

    public function increment(string $key, int $by, int $seconds): int
    {
        return (int) $this->change($key, $seconds, fn (?int $count): int => (int) $count + $by);
    }

    public function count(string $key): int
    {
        return $this->read($this->file($key))[0] ?? 0;
    }

    public function has(string $key): bool
    {
        return $this->read($this->file($key)) !== null;
    }

    public function forget(string $key): void
    {
        @unlink($this->file($key));
    }

    /**
     * Deletes expired counters.
     */
    public function prune(): void
    {
        foreach (glob($this->directory->path.'/*.count') ?: [] as $file) {
            $handle = @fopen($file, 'r');

            // Skips a file that is in use, and reads it only once nobody else can change it.
            if ($handle === false || ! flock($handle, LOCK_EX | LOCK_NB)) {
                continue;
            }

            if ($this->parse((string) stream_get_contents($handle)) === null) {
                @unlink($file);
            }

            fclose($handle);
        }
    }

    /**
     * @param  Closure(?int): ?int  $change  Gets the current count and returns the new one, or null to leave it.
     */
    private function change(string $key, int $seconds, Closure $change): ?int
    {
        $this->directory->create();
        $handle = $this->open($this->file($key));

        try {
            [$count, $expiresAt] = $this->parse((string) stream_get_contents($handle)) ?? [null, $this->now() + $seconds];
            $new = $change($count);

            if ($new !== null) {
                // Always the same length, so writing over the old value never leaves part of it behind.
                $line = sprintf('%020d %020d', $new, $expiresAt);

                if (! rewind($handle) || fwrite($handle, $line) !== strlen($line)) {
                    throw new RuntimeException("Blackwall cannot write to [{$this->directory->path}].");
                }
            }

            return $new;
        } finally {
            fclose($handle);
        }
    }

    /**
     * Opens and locks a file, again if it was deleted while waiting for the lock.
     *
     * @return resource
     */
    private function open(string $file)
    {
        while (true) {
            $handle = @fopen($file, 'c+');

            if ($handle === false || ! flock($handle, LOCK_EX)) {
                throw is_file($file) && ! is_writable($file)
                    ? $this->directory->unusable()
                    : new RuntimeException("Blackwall cannot write to [{$this->directory->path}].");
            }

            clearstatcache(true, $file);

            if (@fileinode($file) === (fstat($handle)['ino'] ?? null)) {
                return $handle;
            }

            fclose($handle);
        }
    }

    /**
     * @return array{int, int}|null
     */
    private function read(string $file): ?array
    {
        return $this->parse(is_file($file) ? (string) @file_get_contents($file) : '');
    }

    /**
     * @return array{int, int}|null The count and when it expires, or null when it already has.
     */
    private function parse(string $line): ?array
    {
        if (preg_match('/\A(\d{20}) (\d{20})\z/', $line, $matches) !== 1 || (int) $matches[2] <= $this->now()) {
            return null;
        }

        return [(int) $matches[1], (int) $matches[2]];
    }

    private function file(string $key): string
    {
        return $this->directory->path.'/'.hash('sha256', $key).'.count';
    }

    private function now(): int
    {
        return $this->now instanceof Closure ? ($this->now)() : time();
    }
}
