<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Blocklists;

use Blackwall\Blackwall\Block;
use Blackwall\Blackwall\Contracts\Blocklist;
use Blackwall\Blackwall\Contracts\ListsBlocks;
use Blackwall\Blackwall\Support\Directory;
use Closure;
use RuntimeException;

/**
 * One small file for each client, so a lookup stays fast however long the list gets.
 * Each server has its own list, so use it for a single server.
 */
final readonly class FileBlocklist implements Blocklist, ListsBlocks
{
    private Directory $directory;

    /**
     * @param  string  $directory  Keep it outside the web root.
     */
    public function __construct(string $directory)
    {
        $this->directory = new Directory($directory);
    }

    public function contains(string ...$clients): bool
    {
        $this->directory->check();

        return array_any($clients, fn (string $client): bool => $this->read($this->file($client)) instanceof Block);
    }

    public function add(Block $block): void
    {
        $this->directory->create();

        $this->locked(function () use ($block): void {
            $file = $this->file($block->client);
            $temporary = $file.'.'.bin2hex(random_bytes(6));

            // Renaming is atomic, so another request never reads half a file.
            if (@file_put_contents($temporary, json_encode($block, JSON_THROW_ON_ERROR)) === false || ! @rename($temporary, $file)) {
                @unlink($temporary);

                throw new RuntimeException("Blackwall cannot write to [{$this->directory->path}].");
            }

            // Now and then, so expired files do not pile up.
            if (random_int(1, 100) === 1) {
                $this->prune();
            }
        });
    }

    public function remove(string $client): void
    {
        $this->directory->check();
        $file = $this->file($client);

        if (! is_file($file)) {
            return;
        }

        $this->locked(function () use ($file): void {
            if (! @unlink($file) && is_file($file)) {
                throw $this->directory->unusable();
            }
        });
    }

    public function all(): array
    {
        $this->directory->check();

        return array_values(array_filter(array_map($this->read(...), $this->files())));
    }

    private function prune(): void
    {
        foreach ($this->files() as $file) {
            if (! $this->read($file) instanceof Block) {
                @unlink($file);
            }
        }
    }

    /**
     * Only one process changes the list at a time, so clearing an expired block never removes a new one.
     *
     * @param  Closure(): void  $change
     */
    private function locked(Closure $change): void
    {
        $file = $this->directory->path.'/lock';
        $lock = @fopen($file, 'c');

        if ($lock === false || ! flock($lock, LOCK_EX)) {
            throw is_file($file) && ! is_writable($file)
                ? $this->directory->unusable()
                : new RuntimeException("Blackwall cannot lock [{$this->directory->path}].");
        }

        try {
            $change();
        } finally {
            fclose($lock);
        }
    }

    private function read(string $file): ?Block
    {
        if (! is_file($file)) {
            return null;
        }

        $json = @file_get_contents($file);

        if ($json === false) {
            clearstatcache(true, $file);

            return is_file($file) ? throw $this->directory->unusable() : null;
        }

        $data = json_decode($json, true);
        $data = is_array($data) ? $data : [];
        $client = $data['client'] ?? null;
        $reason = $data['reason'] ?? null;
        $expiresAt = $data['expiresAt'] ?? null;
        $incident = $data['incident'] ?? null;

        return is_string($client) && is_string($reason) && is_int($expiresAt) && $expiresAt > time()
            ? new Block($client, $reason, $expiresAt, is_string($incident) ? $incident : null)
            : null;
    }

    /**
     * @return list<string>
     */
    private function files(): array
    {
        return glob($this->directory->path.'/*.json') ?: [];
    }

    private function file(string $client): string
    {
        return $this->directory->path.'/'.hash('sha256', $client).'.json';
    }
}
