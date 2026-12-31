<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Blocklists;

use Blackwall\Blackwall\Block;
use Blackwall\Blackwall\Contracts\Blocklist;
use Blackwall\Blackwall\Contracts\ListsBlocks;
use Blackwall\Blackwall\Support\Database;
use Closure;
use InvalidArgumentException;
use PDO;
use PDOException;

/**
 * Shared by every server and survives a cache clear. Works with any PDO database.
 */
final readonly class DatabaseBlocklist implements Blocklist, ListsBlocks
{
    private Database $database;

    /**
     * @param  Closure(): PDO  $connection  Called on use, so nothing connects until it has to.
     * @param  (Closure(PDOException): ?PDO)|null  $reconnect  Returns a new connection when the old one was lost.
     */
    public function __construct(
        Closure $connection,
        private string $table = 'blackwall_blocks',
        ?Closure $reconnect = null,
    ) {
        $this->database = new Database($connection, $reconnect);

        if (preg_match('/^\w+$/', $table) !== 1) {
            throw new InvalidArgumentException("[{$table}] is not a valid table name.");
        }
    }

    public function contains(string ...$clients): bool
    {
        if ($clients === []) {
            return false;
        }

        $places = implode(', ', array_fill(0, count($clients), '?'));

        return $this->database->query(
            "SELECT 1 FROM {$this->table} WHERE client IN ({$places}) AND expires_at > ?",
            [...array_values($clients), time()],
        )->fetchColumn() !== false;
    }

    public function add(Block $block): void
    {
        // Blocks are rare, so this is also the moment to clear out expired ones.
        $this->database->query("DELETE FROM {$this->table} WHERE client = ? OR expires_at <= ?", [$block->client, time()]);

        try {
            $this->database->query(
                "INSERT INTO {$this->table} (client, reason, expires_at, incident) VALUES (?, ?, ?, ?)",
                [$block->client, $block->reason, $block->expiresAt, $block->incident],
            );
        } catch (PDOException $pdoException) {
            // Another request blocked the same client a moment ago.
            if (! str_starts_with((string) $pdoException->getCode(), '23')) {
                throw $pdoException;
            }
        }
    }

    public function remove(string $client): void
    {
        $this->database->query("DELETE FROM {$this->table} WHERE client = ?", [$client]);
    }

    public function all(): array
    {
        $statement = $this->database->query(
            "SELECT client, reason, expires_at, incident FROM {$this->table} WHERE expires_at > ? ORDER BY expires_at DESC",
            [time()],
        );

        /** @var list<array{client: string, reason: string, expires_at: int|string, incident: string|null}> $rows */
        $rows = $statement->fetchAll(PDO::FETCH_ASSOC);

        return array_map(
            fn (array $row): Block => new Block($row['client'], $row['reason'], (int) $row['expires_at'], $row['incident']),
            $rows,
        );
    }

    /**
     * Applications without migrations can call this once.
     */
    public function createTable(): void
    {
        $this->database->query("CREATE TABLE {$this->table} (client VARCHAR(100) NOT NULL PRIMARY KEY, reason VARCHAR(50) NOT NULL, expires_at BIGINT NOT NULL, incident VARCHAR(16))");
    }
}
