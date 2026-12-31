<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Drivers;

use Blackwall\Blackwall\Blocklists\DatabaseBlocklist;
use Blackwall\Blackwall\Contracts\Driver;
use Blackwall\Blackwall\Stores\DatabaseStore;
use Closure;
use PDO;
use PDOException;

/**
 * Shared by every server and survives a cache clear. Works with any PDO database.
 */
final readonly class DatabaseDriver implements Driver
{
    /**
     * @param  Closure(): PDO  $connection  Called on use, so nothing connects until it has to.
     * @param  (Closure(PDOException): ?PDO)|null  $reconnect  Returns a new connection when the old one was lost, for
     *                                                         processes that live longer than one request.
     */
    public function __construct(
        private Closure $connection,
        private string $prefix = 'blackwall_',
        private ?Closure $reconnect = null,
    ) {}

    public function blocklist(): DatabaseBlocklist
    {
        return new DatabaseBlocklist($this->connection, $this->prefix.'blocks', $this->reconnect);
    }

    public function store(): DatabaseStore
    {
        return new DatabaseStore($this->connection, $this->prefix.'counters', reconnect: $this->reconnect);
    }

    /**
     * Applications without migrations can call this once.
     */
    public function createTables(): void
    {
        $this->blocklist()->createTable();
        $this->store()->createTable();
    }
}
