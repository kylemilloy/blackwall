<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Laravel;

use Blackwall\Blackwall\Contracts\Driver;
use Blackwall\Blackwall\Settings;
use Closure;
use Illuminate\Database\DatabaseTransactionsManager;
use Illuminate\Http\Request;
use Illuminate\Log\LogManager;

/**
 * Logs setup mistakes that are not worth stopping the application for, each at most once a day.
 */
final readonly class SetupWarnings
{
    private const int ONE_DAY = 86_400;

    public function __construct(
        private Driver $driver,
        private LogManager $log,
        private DatabaseTransactionsManager $transactions,
    ) {}

    public function check(Request $request): void
    {
        if (! in_array(config('blackwall.linked_visits'), Settings::LINKED_VISITS, true)) {
            $this->warn(
                'bad-linked-visits',
                'Blackwall: "linked_visits" in config/blackwall.php must be "refuse" or "block". Using "refuse" until it is.',
            );
        }

        $isForwarded = $request->headers->has('X-Forwarded-For') || $request->headers->has('Forwarded');

        // One block could then shut everyone out.
        if ($isForwarded && ! $request->isFromTrustedProxy()) {
            $this->warn(
                'untrusted-proxy',
                'Blackwall: TRUSTED PROXIES ARE NOT SET UP. A request came through a proxy Laravel does not trust, so '
                .'visitors may all appear to share its address, and blocking one attacker could block EVERYONE. Set '
                .'trustProxies() in bootstrap/app.php. If you have no proxy, a visitor faked the header and you can '
                .'ignore this.',
                ['proxy' => $request->server('REMOTE_ADDR')],
            );
        }
    }

    /**
     * Helps build the list of allowed hosts while there is none.
     */
    public function checkOutgoing(string $host): void
    {
        if (config('blackwall.enabled') && config('blackwall.outgoing_requests.allowed_hosts') === null) {
            $host = strtolower($host);
            $log = fn () => $this->warn(
                'unlisted-host:'.hash('sha256', $host),
                "Blackwall: this application called [{$host}]. If it should, add it to \"outgoing_requests.allowed_hosts\" in "
                .'config/blackwall.php. Once that list is set, every other host is refused.',
                level: 'info',
            );

            $this->afterTransactions($log);
        }
    }

    /**
     * Writing inside the application's transaction could make it wait or fail, and lose the application's own work.
     * This checks again after each commit, because another connection may still have a transaction open.
     */
    private function afterTransactions(Closure $callback): void
    {
        if ($this->transactions->callbackApplicableTransactions()->isEmpty()) {
            $callback();

            return;
        }

        $this->transactions->addCallback(fn () => $this->afterTransactions($callback));
    }

    /**
     * @param  array<string, mixed>  $context
     */
    private function warn(string $key, string $message, array $context = [], string $level = 'error'): void
    {
        // A failure here must not break the application either.
        rescue(function () use ($key, $message, $context, $level): void {
            if ($this->driver->store()->add($key, self::ONE_DAY)) {
                $this->log->channel(Config::text('blackwall.log_channel'))->log($level, $message, $context);
            }
        });
    }
}
