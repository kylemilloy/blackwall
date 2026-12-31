<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Laravel\Console;

use Blackwall\Blackwall\Block;
use Blackwall\Blackwall\Contracts\Driver;
use Blackwall\Blackwall\Contracts\ListsBlocks;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\Date;

final class ListCommand extends Command
{
    protected $signature = 'blackwall:list';

    protected $description = 'Show the clients Blackwall is blocking';

    public function handle(Driver $driver): int
    {
        $blocklist = $driver->blocklist();

        if (! $blocklist instanceof ListsBlocks) {
            $this->components->error('The cache driver cannot list its blocks. Use the database or file driver.');

            return self::FAILURE;
        }

        $this->table(['Client', 'Reason', 'Until'], array_map(fn (Block $block): array => [
            $block->client,
            $block->reason,
            Date::createFromTimestamp($block->expiresAt, config()->string('app.timezone'))->toDateTimeString(),
        ], $blocklist->all()));

        return self::SUCCESS;
    }
}
