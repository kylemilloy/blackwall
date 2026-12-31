<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Support;

use Blackwall\Blackwall\Exceptions\Misconfigured;
use Closure;
use InvalidArgumentException;
use PDO;
use PDOException;
use PDOStatement;

/**
 * Runs queries, and tells a database that is set up wrongly from one that is down.
 */
final readonly class Database
{
    /** Access denied, no such database, and no permission on the table, as MySQL numbers them. */
    private const array MYSQL_SETUP_ERRORS = [1044, 1045, 1049, 1142];

    /** For errors whose codes also cover an outage, as PostgreSQL's do when connecting. */
    private const string SETUP_MESSAGES = '/no such table|has no column|no such column|readonly database|unable to open database'
        .'|could not find driver|password authentication failed|no password supplied|no pg_hba\.conf entry'
        .'|(?:database|role) "[^"]*" does not exist/';

    /**
     * @param  Closure(): PDO  $connection  Called on use, so nothing connects until it has to.
     * @param  (Closure(PDOException): ?PDO)|null  $reconnect  Returns a new connection when the old one was lost.
     */
    public function __construct(
        private Closure $connection,
        private ?Closure $reconnect = null,
    ) {}

    /**
     * @param  list<string|int|null>  $bindings
     */
    public function query(string $sql, array $bindings = []): PDOStatement
    {
        try {
            try {
                return $this->run(($this->connection)(), $sql, $bindings);
            } catch (PDOException $exception) {
                $pdo = $this->reconnect instanceof Closure ? ($this->reconnect)($exception) : null;

                return $pdo instanceof PDO ? $this->run($pdo, $sql, $bindings) : throw $exception;
            }
        } catch (InvalidArgumentException $exception) {
            throw new Misconfigured("Blackwall cannot use its database: {$exception->getMessage()}", previous: $exception);
        } catch (PDOException $exception) {
            throw self::isSetupError($exception)
                ? new Misconfigured("Blackwall cannot use its tables. Have you created them? {$exception->getMessage()}", previous: $exception)
                : $exception;
        }
    }

    /**
     * Leaves out the rest of class 42, where MySQL also puts "too many connections".
     */
    public static function isSetupError(PDOException $exception): bool
    {
        $state = $exception->errorInfo[0] ?? null;
        $state = is_string($state) ? $state : (string) $exception->getCode();

        return preg_match('/^(28|3D|3F|42S|42P|42501|42703)/', $state) === 1
            || in_array($exception->errorInfo[1] ?? $exception->getCode(), self::MYSQL_SETUP_ERRORS, true)
            || preg_match(self::SETUP_MESSAGES, $exception->getMessage()) === 1;
    }

    /**
     * @param  list<string|int|null>  $bindings
     */
    private function run(PDO $pdo, string $sql, array $bindings): PDOStatement
    {
        $statement = $pdo->prepare($sql);
        $statement->execute($bindings);

        return $statement;
    }
}
