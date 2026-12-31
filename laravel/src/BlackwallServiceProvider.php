<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Laravel;

use Blackwall\Blackwall\Blackwall;
use Blackwall\Blackwall\Contracts\Driver;
use Blackwall\Blackwall\Contracts\Reporter;
use Blackwall\Blackwall\Drivers\CacheDriver;
use Blackwall\Blackwall\Drivers\DatabaseDriver;
use Blackwall\Blackwall\Drivers\FileDriver;
use Blackwall\Blackwall\Events\SignalDetected;
use Blackwall\Blackwall\Exceptions\Misconfigured;
use Blackwall\Blackwall\Laravel\Console\CheckCommand;
use Blackwall\Blackwall\Laravel\Console\HitsCommand;
use Blackwall\Blackwall\Laravel\Console\ListCommand;
use Blackwall\Blackwall\Laravel\Console\TokenCommand;
use Blackwall\Blackwall\Laravel\Console\UnblockCommand;
use Blackwall\Blackwall\Laravel\Http\Middleware\AllowFields;
use Blackwall\Blackwall\Laravel\Http\Middleware\InspectRequests;
use Blackwall\Blackwall\Laravel\Listeners\DetectPasswordSpraying;
use Blackwall\Blackwall\Laravel\Listeners\RecordSignal;
use Blackwall\Blackwall\OutboundGuard;
use Blackwall\Blackwall\Settings;
use Illuminate\Auth\Events\Failed;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Contracts\Database\LostConnectionDetector;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Contracts\Http\Kernel as KernelContract;
use Illuminate\Database\DatabaseTransactionsManager;
use Illuminate\Foundation\Http\Kernel;
use Illuminate\Log\LogManager;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\ServiceProvider;
use PDO;
use PDOException;
use Psr\Http\Message\RequestInterface;
use Psr\Log\LoggerInterface;

final class BlackwallServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        // Laravel shares this under its short name only, and a new one would know of no open transactions. An application
        // without the database service has none.
        $this->app->when(SetupWarnings::class)
            ->needs(DatabaseTransactionsManager::class)
            ->give(fn (Application $app): DatabaseTransactionsManager => $app->bound('db.transactions')
                ? $app->make('db.transactions')
                : new DatabaseTransactionsManager);

        $this->mergeConfigFrom(__DIR__.'/../config/blackwall.php', 'blackwall');

        $this->app->singleton(Settings::class, fn (): Settings => $this->settings());
        $this->app->singleton(Driver::class, fn (Application $app): Driver => match (config('blackwall.driver')) {
            'database' => $this->databaseDriver(),
            'cache' => new CacheDriver(new CacheStore(
                fn (): Repository => $app->make(CacheFactory::class)->store(Config::text('blackwall.drivers.cache.store')),
                config()->string('blackwall.drivers.cache.prefix'),
            )),
            'file' => new FileDriver(config()->string('blackwall.drivers.file.path'), config()->string('blackwall.drivers.file.prefix')),
            default => throw new Misconfigured('The Blackwall driver must be "database", "cache" or "file".'),
        });
        $this->app->singleton(Reporter::class, fn (Application $app): Reporter => new EventReporter(
            $this->logger($app->make('log'), Config::text('blackwall.log_channel')),
            $app->make(Dispatcher::class),
            $this->breachAlert(),
        ));
        $this->app->singleton(Blackwall::class);
    }

    public function boot(Router $router): void
    {
        $this->publishes([__DIR__.'/../config/blackwall.php' => config_path('blackwall.php')], 'blackwall-config');

        if (config('blackwall.driver') === 'database') {
            $this->loadMigrationsFrom(__DIR__.'/../database/migrations/2026_12_31_000000_create_blackwall_tables.php');
        }

        if (RecordSignal::isOn()) {
            $this->loadMigrationsFrom(__DIR__.'/../database/migrations/2026_12_31_000001_create_blackwall_hits_table.php');
        }

        // Registered even when disabled, so routes that name it keep working.
        $router->aliasMiddleware('blackwall.allowed_fields', AllowFields::class);

        if ($this->app->runningInConsole()) {
            $this->commands([CheckCommand::class, HitsCommand::class, ListCommand::class, TokenCommand::class, UnblockCommand::class]);
        }

        if (! config('blackwall.enabled')) {
            return;
        }

        Event::listen(Failed::class, DetectPasswordSpraying::class);
        Event::listen(SignalDetected::class, RecordSignal::class);

        if (config('blackwall.outgoing_requests.enabled')) {
            Http::globalRequestMiddleware(
                function (RequestInterface $request): RequestInterface {
                    $request = $this->app->make(OutboundGuard::class)($request);
                    $this->app->make(SetupWarnings::class)->checkOutgoing($request->getUri()->getHost());

                    return $request;
                },
            );
        }

        $kernel = $this->app->make(KernelContract::class);

        // Appended so it runs after TrustProxies has worked out the visitor's real address.
        if ($kernel instanceof Kernel) {
            $kernel->pushMiddleware(InspectRequests::class);
        }
    }

    /**
     * Uses the log itself when no channel is set or, in an application's tests, when Log::spy() has no channels.
     */
    private function logger(LoggerInterface $log, ?string $channel): LoggerInterface
    {
        $logger = $channel !== null && $log instanceof LogManager ? $log->channel($channel) : null;

        return $logger instanceof LoggerInterface ? $logger : $log;
    }

    private function breachAlert(): bool|string
    {
        $alert = config('blackwall.breach_alert');

        throw_unless(is_bool($alert) || is_string($alert), Misconfigured::class, 'Blackwall: breach_alert must be true, false, "critical", "error" or "warning".');

        return $alert;
    }

    private function databaseDriver(): DatabaseDriver
    {
        $connection = Config::text('blackwall.drivers.database.connection') ?? DB::getDefaultConnection();

        return new DatabaseDriver(
            // Laravel has no PDO after a disconnect, which Octane can do after each request.
            fn (): PDO => DB::connection($connection)->getRawPdo() === null
                ? DB::reconnect($connection)->getPdo()
                : DB::connection($connection)->getPdo(),
            Config::text("database.connections.{$connection}.prefix").config()->string('blackwall.drivers.database.prefix'),
            // Octane and queue workers keep a connection open for longer than the database may.
            function (PDOException $exception) use ($connection): ?PDO {
                $isLost = $this->app->make(LostConnectionDetector::class)->causedByLostConnection($exception);

                return $isLost && DB::connection($connection)->transactionLevel() === 0
                    ? DB::reconnect($connection)->getPdo()
                    : null;
            },
        );
    }

    private function settings(): Settings
    {
        /**
         * What the file should hold. Settings checks the values, and strict types refuse the rest.
         *
         * @var array{
         *     enabled: bool,
         *     trusted_ips: list<string>,
         *     trusted_paths: list<string>,
         *     block_for: array<string, int>,
         *     refused_fields: list<string>,
         *     honeypot: array{paths: list<string>, accounts: list<string>|string, keys: list<string>|string},
         *     linked_visits: mixed,
         *     notice: mixed,
         *     missing_pages: array{block_at: int, window_seconds: int, suspicious_at: int, ignored_paths: list<string>},
         *     failed_logins: array{block_at: int, window_seconds: int, report_at: int, account_fields: mixed},
         *     weak_signs: array{block_at: int, window_seconds: int},
         *     outgoing_requests: array{refused_hosts: list<string>, allowed_hosts: list<string>|null},
         * } $config
         */
        $config = config('blackwall');
        $accountFields = $config['failed_logins']['account_fields'];

        // The sign-in listener would quietly find nothing with a bad list.
        $isList = is_array($accountFields) && $accountFields !== [] && array_all($accountFields, fn (mixed $field): bool => is_string($field));

        throw_unless($isList, Misconfigured::class, 'Blackwall: failed_logins.account_fields must be a list of field names.');

        $notice = $this->notice($config['notice']);

        return new Settings(
            enabled: $config['enabled'],
            trustedIps: $config['trusted_ips'],
            trustedPaths: $config['trusted_paths'],
            blockFor: $config['block_for'],
            refusedFields: $config['refused_fields'],
            honeypotPaths: $config['honeypot']['paths'],
            honeypotAccounts: $config['honeypot']['accounts'],
            honeypotKeys: $config['honeypot']['keys'],
            // SetupWarnings logs an error about any other value.
            linkedVisits: $config['linked_visits'] === 'block' ? 'block' : 'refuse',
            weakSignsBlockAt: $config['weak_signs']['block_at'],
            weakSignsWindow: $config['weak_signs']['window_seconds'],
            missingPagesBlockAt: $config['missing_pages']['block_at'],
            missingPagesWindow: $config['missing_pages']['window_seconds'],
            missingPagesSuspiciousAt: $config['missing_pages']['suspicious_at'],
            missingPagesIgnoredPaths: $config['missing_pages']['ignored_paths'],
            failedLoginsBlockAt: $config['failed_logins']['block_at'],
            failedLoginsWindow: $config['failed_logins']['window_seconds'],
            failedLoginsReportAt: $config['failed_logins']['report_at'],
            refusedHosts: $config['outgoing_requests']['refused_hosts'],
            allowedHosts: $config['outgoing_requests']['allowed_hosts'],
            notice: $notice['text'],
            noticeHeader: $notice['header'],
            noticePath: $notice['path'],
        );
    }

    /**
     * Keys left out keep their default, because Laravel only fills in missing settings at the top level.
     *
     * @return array{text: string|null, header: string, path: string}
     */
    private function notice(mixed $notice): array
    {
        $isOff = $notice === false || $notice === null;

        throw_unless($isOff || is_array($notice), Misconfigured::class, 'Blackwall: notice must be a list of settings, or false to turn it off.');

        $given = is_array($notice) ? $notice : ['text' => null];
        $text = array_key_exists('text', $given) ? $given['text'] : Blackwall::NOTICE;
        $header = $given['header'] ?? Blackwall::NOTICE_HEADER;
        $path = $given['path'] ?? Blackwall::NOTICE_PATH;

        throw_unless(
            ($text === null || $text === false || is_string($text)) && is_string($header) && is_string($path),
            Misconfigured::class,
            'Blackwall: the text, header and path of notice must be text.',
        );

        return ['text' => $text === false ? null : $text, 'header' => $header, 'path' => $path];
    }
}
