<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Laravel\Models;

use Blackwall\Blackwall\Enums\Signal;
use Blackwall\Blackwall\Laravel\Config;
use Carbon\CarbonImmutable;
use Illuminate\Database\Eloquent\Model;
use Override;

/**
 * How often one address set off one signal in one day.
 *
 * @property CarbonImmutable $day
 * @property string $ip An IPv4 address, an IPv6 /64, or "unknown".
 * @property Signal $signal
 * @property string $strength "strong" or "weak".
 * @property int $hits
 * @property CarbonImmutable $first_seen_at
 * @property CarbonImmutable $last_seen_at
 */
final class SignalHit extends Model
{
    public $timestamps = false;

    protected $guarded = [];

    #[Override]
    public function getConnectionName(): ?string
    {
        return Config::text('blackwall.drivers.database.connection') ?? parent::getConnectionName();
    }

    #[Override]
    public function getTable(): string
    {
        return config()->string('blackwall.drivers.database.prefix').'hits';
    }

    /**
     * @return array<string, string>
     */
    #[Override]
    protected function casts(): array
    {
        return [
            'day' => 'immutable_date',
            'signal' => Signal::class,
            'hits' => 'integer',
            'first_seen_at' => 'immutable_datetime',
            'last_seen_at' => 'immutable_datetime',
        ];
    }
}
