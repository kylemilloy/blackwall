<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Stores;

use Blackwall\Blackwall\Contracts\Store;
use Blackwall\Blackwall\Support\Database;
use Closure;
use InvalidArgumentException;
use PDO;
use PDOException;

/**
 * The database does the adding, so simultaneous requests are all counted. Works with any PDO database.
 */
final readonly class DatabaseStore implements Store
{
    private Database $database;

    /**
     * @param  Closure(): PDO  $connection  Called on use, so nothing connects until it has to.
     * @param  (Closure(): int)|null  $now
     * @param  (Closure(PDOException): ?PDO)|null  $reconnect  Returns a new connection when the old one was lost.
     */
    public function __construct(
        Closure $connection,
        private string $table = 'blackwall_counters',
        private ?Closure $now = null,
        ?Closure $reconnect = null,
    ) {
        $this->database = new Database($connection, $reconnect);

        if (preg_match('/^\w+$/', $table) !== 1) {
            throw new InvalidArgumentException("[{$table}] is not a valid table name.");
        }
    }

    public function add(string $key, int $seconds): bool
    {
        $added = ! $this->has($key) && $this->insert($key, 1, $seconds);

        // Now and then, so expired rows do not pile up.
        if ($added && random_int(1, 1000) === 1) {
            $this->prune();
        }

        return $added;
    }

    public function increment(string $key, int $by, int $seconds): int
    {
        // When the insert fails, another request started the counter a moment ago, so there is now one to raise.
        if (! $this->raise($key, $by) && ! $this->insert($key, $by, $seconds)) {
            $this->raise($key, $by);
        }

        return $this->count($key);
    }

    public function count(string $key): int
    {
        return (int) $this->database->query(
            "SELECT hits FROM {$this->table} WHERE name = ? AND expires_at > ?",
            [$key, $this->now()],
        )->fetchColumn();
    }

    public function has(string $key): bool
    {
        return $this->count($key) > 0;
    }

    public function forget(string $key): void
    {
        $this->database->query("DELETE FROM {$this->table} WHERE name = ?", [$key]);
    }

    /**
     * Deletes expired counters.
     */
    public function prune(): void
    {
        $this->database->query("DELETE FROM {$this->table} WHERE expires_at <= ?", [$this->now()]);
    }

    /**
     * Applications without migrations can call this once.
     */
    public function createTable(): void
    {
        $this->database->query("CREATE TABLE {$this->table} (name VARCHAR(255) NOT NULL PRIMARY KEY, hits BIGINT NOT NULL, expires_at BIGINT NOT NULL)");
    }

    private function raise(string $key, int $by): bool
    {
        return $this->database->query(
            "UPDATE {$this->table} SET hits = hits + ? WHERE name = ? AND expires_at > ?",
            [$by, $key, $this->now()],
        )->rowCount() > 0;
    }

    /**
     * @return bool False when another request added the same counter first.
     */
    private function insert(string $key, int $hits, int $seconds): bool
    {
        $this->database->query("DELETE FROM {$this->table} WHERE name = ? AND expires_at <= ?", [$key, $this->now()]);

        try {
            $this->database->query(
                "INSERT INTO {$this->table} (name, hits, expires_at) VALUES (?, ?, ?)",
                [$key, $hits, $this->now() + $seconds],
            );

            return true;
        } catch (PDOException $pdoException) {
            if (! str_starts_with((string) $pdoException->getCode(), '23')) {
                throw $pdoException;
            }

            return false;
        }
    }

    private function now(): int
    {
        return $this->now instanceof Closure ? ($this->now)() : time();
    }
}
