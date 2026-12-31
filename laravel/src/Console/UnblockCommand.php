<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Laravel\Console;

use Blackwall\Blackwall\Blackwall;
use Blackwall\Blackwall\Contracts\Driver;
use Blackwall\Blackwall\Contracts\ListsBlocks;
use Illuminate\Console\Command;
use Illuminate\Support\Str;

final class UnblockCommand extends Command
{
    protected $signature = 'blackwall:unblock {client : An IP address, or a client as shown by blackwall:list}';

    protected $description = 'Let a client blocked by Blackwall back in';

    public function handle(Blackwall $blackwall, Driver $driver): int
    {
        $client = $this->argument('client');

        if (! is_string($client) || (filter_var($client, FILTER_VALIDATE_IP) === false && ! Str::startsWith($client, ['ip:', 'session:']))) {
            $this->components->error('Give an IP address, or a client as shown by blackwall:list.');

            return self::FAILURE;
        }

        foreach ($blackwall->unblock($client) as $unblocked) {
            $this->components->info("[{$unblocked}] is not blocked.");
        }

        if (! $driver->blocklist() instanceof ListsBlocks) {
            $this->components->warn('The cache driver cannot find sessions blocked with an address. That visitor may need to clear their cookies.');
        }

        return self::SUCCESS;
    }
}
