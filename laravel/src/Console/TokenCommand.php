<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Laravel\Console;

use Blackwall\Blackwall\Laravel\CheckTokens;
use Illuminate\Console\Command;

final class TokenCommand extends Command
{
    private const int ONE_DAY = 1440;

    protected $signature = 'blackwall:token {--ttl=60 : How many minutes the token works for, up to a day}';

    protected $description = 'Make a token that lets blackwall:check test this application from another machine';

    public function handle(CheckTokens $tokens): int
    {
        $minutes = filter_var($this->option('ttl'), FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => self::ONE_DAY]]);

        if ($minutes === false) {
            $this->components->error('--ttl must be a number of minutes from 1 to '.self::ONE_DAY.'.');

            return self::FAILURE;
        }

        $token = $tokens->create($minutes * 60);

        $this->components->info("This token works for {$minutes} minutes. From the other machine, run:");
        $this->line('  php artisan blackwall:check '.config()->string('app.url')." --token={$token}");

        return self::SUCCESS;
    }
}
