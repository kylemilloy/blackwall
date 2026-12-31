<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Laravel\Console;

use Blackwall\Blackwall\Laravel\Listeners\RecordSignal;
use Blackwall\Blackwall\Laravel\Models\SignalHit;
use Blackwall\Blackwall\Support\IpAddress;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\Date;

final class HitsCommand extends Command
{
    protected $signature = 'blackwall:hits
        {--days=30 : How many days to look back, today included}
        {--ip= : Show only this address}
        {--limit=50 : How many lines to show, most hits first}';

    protected $description = 'Show how often each address set off a strong or weak signal';

    public function handle(): int
    {
        if (! RecordSignal::isOn()) {
            $this->components->error('Recording is off. Set BLACKWALL_RECORDING=true and run php artisan migrate.');

            return self::FAILURE;
        }

        $positive = ['options' => ['min_range' => 1]];
        $days = filter_var($this->option('days'), FILTER_VALIDATE_INT, $positive);
        $limit = filter_var($this->option('limit'), FILTER_VALIDATE_INT, $positive);

        if ($days === false || $limit === false) {
            $this->components->error('--days and --limit must be whole numbers, 1 or more.');

            return self::FAILURE;
        }

        $ip = $this->option('ip');
        $address = is_string($ip) ? IpAddress::parse($ip) : null;

        if (is_string($ip) && ! $address instanceof IpAddress) {
            $this->components->error("[{$ip}] is not an IP address.");

            return self::FAILURE;
        }

        $hits = SignalHit::query()
            // Named here so that Laravel quotes them, because "signal" is a reserved word in MySQL.
            ->select(['ip', 'strength', 'signal'])
            ->selectRaw('sum(hits) as hits, min(first_seen_at) as first_seen_at, max(last_seen_at) as last_seen_at')
            ->where('day', '>=', Date::now()->subDays($days - 1)->toDateString())
            ->when($address, fn ($query, IpAddress $address) => $query->where('ip', $address->client()))
            ->groupBy('ip', 'strength', 'signal')
            ->orderByRaw('sum(hits) desc')
            ->limit($limit)
            ->get();

        $this->table(['Address', 'Strength', 'Signal', 'Hits', 'First seen', 'Last seen'], $hits->map(fn (SignalHit $hit): array => [
            $hit->ip,
            $hit->strength,
            $hit->signal->value,
            $hit->hits,
            $hit->first_seen_at->toDateTimeString(),
            $hit->last_seen_at->toDateTimeString(),
        ])->all());

        return self::SUCCESS;
    }
}
