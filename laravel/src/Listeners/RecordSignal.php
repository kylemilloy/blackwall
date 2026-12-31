<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Laravel\Listeners;

use Blackwall\Blackwall\Events\SignalDetected;
use Blackwall\Blackwall\Laravel\Models\SignalHit;
use Blackwall\Blackwall\Support\IpAddress;
use Illuminate\Support\Facades\Date;

/**
 * Counts signs by address, signal and day.
 */
final readonly class RecordSignal
{
    /**
     * Null in the config follows the driver, so the cache and file drivers need no database unless you ask for one.
     */
    public static function isOn(): bool
    {
        // Rector would turn "config() ?? $default" into config($key, $default), which ignores a setting that is null.
        $enabled = config('blackwall.recording.enabled');

        return $enabled === null ? config('blackwall.driver') === 'database' : (bool) $enabled;
    }

    public function handle(SignalDetected $event): void
    {
        if (! self::isOn()) {
            return;
        }

        // Reported but not thrown, so the application's own listeners still hear about the sign.
        rescue(function () use ($event): void {
            $this->count($event);
            $this->prune();
        });
    }

    private function count(SignalDetected $event): void
    {
        $now = Date::now()->toDateTimeString();
        $row = [
            'day' => Date::now()->toDateString(),
            // One IPv6 customer has a whole /64, which is also what a block covers.
            'ip' => IpAddress::parse($event->ip)?->client() ?? 'unknown',
            'signal' => $event->signal->value,
        ];

        // The database does the adding, so simultaneous requests are all counted.
        $raise = fn (): int => SignalHit::query()->where($row)->increment('hits', 1, ['last_seen_at' => $now]);

        if ($raise() > 0) {
            return;
        }

        $inserted = SignalHit::query()->insertOrIgnore([
            ...$row,
            'strength' => $event->signal->isStrong() ? 'strong' : 'weak',
            'hits' => 1,
            'first_seen_at' => $now,
            'last_seen_at' => $now,
        ]);

        // Another request started the row a moment ago, so there is now one to raise.
        if ($inserted === 0) {
            $raise();
        }
    }

    /**
     * Now and then, so old addresses are not kept for longer than you said.
     */
    private function prune(): void
    {
        $days = config()->integer('blackwall.recording.keep_days');

        if (random_int(1, 500) === 1) {
            SignalHit::query()->where('day', '<', Date::now()->subDays($days)->toDateString())->delete();
        }
    }
}
