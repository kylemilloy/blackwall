<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Laravel\Console;

use Blackwall\Blackwall\Laravel\CheckTokens;
use Blackwall\Blackwall\Laravel\Config;
use Blackwall\Blackwall\Settings;
use Blackwall\Blackwall\Support\IpAddress;
use Illuminate\Console\Command;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\Pool;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;

final class CheckCommand extends Command
{
    private const string SLASH_REMOVED = '<fg=yellow>the web server removes the last slash, so this one does nothing here</>';

    private const int TEN_MINUTES = 600;

    /** Few enough that the check does not strain the site. */
    private const int AT_ONCE = 10;

    protected $signature = 'blackwall:check
        {url? : The address of the live site. APP_URL by default}
        {--token= : A token from blackwall:token, needed when this is not one of the site\'s own servers}';

    protected $description = 'Check that requests for honeypot URLs reach Blackwall and are not answered by the web server';

    public function handle(CheckTokens $tokens, Settings $settings): int
    {
        $url = $this->argument('url');
        $url = rtrim(is_string($url) ? $url : Config::text('app.url') ?? '', '/');

        if (! Str::isUrl($url, ['http', 'https'])) {
            $this->components->error('Give a full address, such as https://example.com.');

            return self::FAILURE;
        }

        $token = $this->option('token');
        $token = is_string($token) ? $token : $tokens->create(self::TEN_MINUTES);

        try {
            // Tried on a harmless page first, because touching a honeypot with a bad token would block this machine.
            $response = $this->request($url, $token);
            $address = $response->json('blackwall.address');

            if (! is_string($address)) {
                $this->explainNoAnswer($url, $response);

                return self::FAILURE;
            }

            $this->components->info("Blackwall answered. It sees this machine as [{$address}].");

            if (! IpAddress::parse($address)?->isPublic()) {
                $this->components->warn('That is a private address. If this machine is outside your network, trusted proxies are not set up correctly.');
            }

            $notice = $settings->notice === null ? [] : [$settings->noticePath];
            $paths = array_values(array_unique(array_map($this->example(...), [...$settings->honeypotPaths, ...$notice])));
            $problems = $this->problems($url, $paths, $token);
        } catch (ConnectionException $connectionException) {
            $this->components->error("Could not connect: {$connectionException->getMessage()}");

            return self::FAILURE;
        }

        foreach ($problems as $path => $problem) {
            $this->components->twoColumnDetail("/{$path}", $problem);
        }

        $total = count($paths);
        $working = $total - count($problems);

        if (array_diff($problems, [self::SLASH_REMOVED]) !== []) {
            $this->components->error("{$working} of {$total} honeypots work. For the rest, change the web server or CDN to pass those URLs to PHP.");

            return self::FAILURE;
        }

        $this->components->info($problems === [] ? "Every honeypot URL works. Checked {$total}." : "{$working} of {$total} honeypots work.");

        return self::SUCCESS;
    }

    /**
     * Redirects are not followed, so the token is never sent to another site.
     *
     * @throws ConnectionException
     */
    private function request(string $url, string $token): Response
    {
        return $this->prepare(Http::createPendingRequest(), $token)->get($url);
    }

    private function prepare(PendingRequest $request, string $token): PendingRequest
    {
        return $request->withHeaders([CheckTokens::HEADER => $token])->withoutRedirecting()->timeout(10);
    }

    /**
     * @param  list<string>  $paths
     * @return array<string, string> What is wrong, for each path that has a problem.
     */
    private function problems(string $url, array $paths, string $token): array
    {
        $problems = [];

        foreach (array_chunk($paths, self::AT_ONCE) as $chunk) {
            $responses = Http::pool(fn (Pool $pool): array => array_map(
                fn (string $path) => $this->prepare($pool->as($path), $token)->get("{$url}/{$path}"),
                $chunk,
            ));

            foreach ($chunk as $path) {
                $response = $responses[$path] ?? null;
                $problem = $response instanceof Response
                    ? $this->problem("{$url}/{$path}", $response)
                    : '<fg=yellow>connection closed before Blackwall</>';

                if ($problem !== null) {
                    $problems[$path] = $problem;
                }
            }
        }

        return $problems;
    }

    private function problem(string $url, Response $response): ?string
    {
        return match (true) {
            $this->removesLastSlash($url, $response) => self::SLASH_REMOVED,
            $response->json('blackwall.honeypot') === true => null,
            $response->json('blackwall.honeypot') === false => '<fg=yellow>reaches Blackwall, but is not a honeypot there</>',
            $response->successful() => "<fg=red>answered {$response->status()} before Blackwall. IS THIS FILE PUBLIC?</>",
            default => "<fg=yellow>answered {$response->status()} before Blackwall</>",
        };
    }

    private function explainNoAnswer(string $url, Response $response): void
    {
        if ($response->redirect()) {
            $this->components->error("[{$url}] redirects to [{$response->header('Location')}]. Check that address instead.");

            return;
        }

        $this->components->error("Blackwall did not recognise the token at [{$url}] (status {$response->status()}). No honeypots were touched.");
        $this->components->bulletList([
            'From another machine, run blackwall:token on the server and pass the result with --token.',
            'The token may have expired.',
            'Blackwall may be off there, or its driver may not work. Look for errors in the log.',
            'A CDN or web server may have answered instead of the application.',
        ]);
    }

    /** Laravel's .htaccess for Apache does this. */
    private function removesLastSlash(string $url, Response $response): bool
    {
        return $response->redirect()
            && str_ends_with($url, '/')
            && parse_url($response->header('Location'), PHP_URL_PATH) === rtrim((string) parse_url($url, PHP_URL_PATH), '/');
    }

    private function example(string $honeypot): string
    {
        return match ($honeypot) {
            '.git/*' => '.git/config',
            '.aws/*' => '.aws/credentials',
            '.ssh/*' => '.ssh/id_rsa',
            default => ltrim(str_replace('*', 'backup', $honeypot), '/'),
        };
    }
}
