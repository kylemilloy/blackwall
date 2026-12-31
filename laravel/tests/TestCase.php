<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Laravel\Tests;

use Blackwall\Blackwall\Laravel\BlackwallServiceProvider;
use Illuminate\Auth\Events\Failed;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Request;
use Orchestra\Testbench\TestCase as TestbenchTestCase;
use Override;

abstract class TestCase extends TestbenchTestCase
{
    use RefreshDatabase;

    /**
     * A public address: private and documentation ranges are never blocked.
     *
     * @var array<string, string>
     */
    protected $serverVariables = ['REMOTE_ADDR' => '8.8.4.4'];

    /**
     * Starts the application again with an environment variable set, as a deploy would.
     */
    public function restartWith(string $variable, string $value): void
    {
        $_ENV[$variable] = $value;

        try {
            $this->refreshApplication();
        } finally {
            unset($_ENV[$variable]);
        }
    }

    /**
     * @return array<int, class-string>
     */
    #[Override]
    protected function getPackageProviders($app): array
    {
        return [BlackwallServiceProvider::class];
    }

    #[Override]
    protected function defineEnvironment($app): void
    {
        $app['config']->set('app.key', 'base64:'.base64_encode(random_bytes(32)));
        $app['config']->set('cache.default', 'array');
        $app['config']->set('database.default', 'testing');
    }

    #[Override]
    protected function defineRoutes($router): void
    {
        $router->any('/', fn (): string => 'home');
        $router->get('/orders/{order}', fn () => abort(404));
        $router->post('/sign-up', fn (): string => 'welcome');
        $router->post('/login', function (Request $request): string {
            event(new Failed('web', null, $request->only('email', 'password')));

            return 'try again';
        });
        $router->post('/staff', fn (): string => 'saved');
    }
}
