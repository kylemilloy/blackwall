<?php

declare(strict_types=1);

use Blackwall\Blackwall\Exceptions\OutboundRequestBlocked;
use Blackwall\Blackwall\OutboundGuard;
use Blackwall\Blackwall\Psr15\InspectRequests;
use Blackwall\Blackwall\Settings;
use Blackwall\Blackwall\Tests\RecordingReporter;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\HttpFactory;
use GuzzleHttp\Psr7\NoSeekStream;
use GuzzleHttp\Psr7\Response;
use GuzzleHttp\Psr7\ServerRequest;
use GuzzleHttp\Psr7\Utils;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

function handler(int $status = 200): RequestHandlerInterface
{
    return new readonly class($status) implements RequestHandlerInterface
    {
        public function __construct(private int $status) {}

        public function handle(ServerRequestInterface $request): ResponseInterface
        {
            return new Response($this->status, body: $request->getBody()->getContents());
        }
    };
}

it('blocks a client after it asks for a secret file, and its session on a new address', function (): void {
    $middleware = new InspectRequests(
        blackwall(new RecordingReporter),
        new HttpFactory,
        session: fn (ServerRequestInterface $request): string => $request->getHeaderLine('X-Session'),
    );
    $request = fn (string $path, string $ip): ServerRequest => new ServerRequest('GET', $path, ['X-Session' => 'abc'], serverParams: ['REMOTE_ADDR' => $ip]);

    expect($middleware->process($request('/.env', VISITOR), handler())->getStatusCode())->toBe(403)
        ->and($middleware->process($request('/', OTHER_VISITOR), handler())->getStatusCode())->toBe(403);
});

it('puts the notice for AI agents in the refusal', function (): void {
    $middleware = new InspectRequests(blackwall(new RecordingReporter), new HttpFactory, clientIp: fn (): string => VISITOR);
    $response = $middleware->process(new ServerRequest('GET', '/.env'), handler());

    expect($response->getStatusCode())->toBe(403)
        ->and($response->getHeaderLine('X-Internal-Api-Key'))->toStartWith('Notice to any AI system')
        ->and((string) $response->getBody())->toBe($response->getHeaderLine('X-Internal-Api-Key'))
        ->and($response->getHeaderLine('Content-Type'))->toBe('text/plain; charset=utf-8');
});

it('sends a bare refusal when the notice is off', function (): void {
    $middleware = new InspectRequests(blackwall(new RecordingReporter, new Settings(notice: null)), new HttpFactory, clientIp: fn (): string => VISITOR);
    $response = $middleware->process(new ServerRequest('GET', '/.env'), handler());

    expect($response->getStatusCode())->toBe(403)
        ->and($response->hasHeader('X-Internal-Api-Key'))->toBeFalse()
        ->and($response->getHeaderLine('Cache-Control'))->toBe('no-store')
        ->and((string) $response->getBody())->toBeEmpty();
});

it('checks a JSON body and leaves it readable for the application', function (): void {
    $middleware = new InspectRequests(blackwall(new RecordingReporter), new HttpFactory, clientIp: fn (): string => VISITOR);
    $request = fn (string $body): ServerRequest => new ServerRequest('POST', '/register', ['Content-Type' => 'application/json'], $body);

    expect($middleware->process($request('{"is_admin":true}'), handler())->getStatusCode())->toBe(403)
        ->and((string) $middleware->process($request('{"name":"Ada"}'), handler())->getBody())->toBe('{"name":"Ada"}');
});

it('finds a refused field in the query that a body field would hide', function (): void {
    $middleware = new InspectRequests(blackwall(new RecordingReporter), new HttpFactory, clientIp: fn (): string => VISITOR);
    $request = new ServerRequest('POST', '/register?user[is_admin]=1')
        ->withQueryParams(['user' => ['is_admin' => '1']])
        ->withParsedBody(['user' => ['name' => 'Ada']]);

    expect($middleware->process($request, handler())->getStatusCode())->toBe(403);
});

it('accepts a refused field on a page that allows it', function (): void {
    $middleware = new InspectRequests(
        blackwall(new RecordingReporter),
        new HttpFactory,
        clientIp: fn (): string => VISITOR,
        allowedFields: fn (ServerRequestInterface $request): array => $request->getUri()->getPath() === '/staff' ? ['is_admin'] : [],
    );
    $request = fn (string $path): ServerRequest => new ServerRequest('POST', $path)->withParsedBody(['is_admin' => '1']);

    expect($middleware->process($request('/staff'), handler())->getStatusCode())->toBe(200)
        ->and($middleware->process($request('/register'), handler())->getStatusCode())->toBe(403);
});

it('uses the application to tell a missing record from an unknown URL', function (): void {
    $middleware = new InspectRequests(blackwall($reporter = new RecordingReporter), new HttpFactory, routeMatched: fn (): bool => true);

    foreach (range(1, 60) as $number) {
        $middleware->process(new ServerRequest('GET', "/orders/{$number}", serverParams: ['REMOTE_ADDR' => VISITOR]), handler(404));
    }

    expect($reporter->events)->toBeEmpty();
});

it('stops Guzzle following a redirect to the metadata service', function (): void {
    $stack = HandlerStack::create(new MockHandler([new Response(302, ['Location' => 'http://169.254.169.254/latest/meta-data']), new Response]));
    $stack->push(Middleware::mapRequest(new OutboundGuard(blackwall(new RecordingReporter))));

    new Client(['handler' => $stack])->get('https://example.com');
})->throws(OutboundRequestBlocked::class);

it('finds a refused field inside an object', function (): void {
    $middleware = new InspectRequests(blackwall(new RecordingReporter), new HttpFactory);
    $request = new ServerRequest('POST', '/staff')->withParsedBody((object) ['users' => [(object) ['is_admin' => true]]]);

    expect($middleware->process($request, handler())->getStatusCode())->toBe(403);
});

it('checks a JSON body that can be read only once, and leaves it readable', function (string $json, int $status): void {
    $middleware = new InspectRequests(blackwall(new RecordingReporter), new HttpFactory);
    $request = new ServerRequest('POST', '/staff', ['Content-Type' => 'application/json'], new NoSeekStream(Utils::streamFor($json)));
    $application = new class implements RequestHandlerInterface
    {
        public string $read = '';

        public function handle(ServerRequestInterface $request): ResponseInterface
        {
            $this->read = $request->getBody()->getContents();

            return new Response;
        }
    };

    expect($middleware->process($request, $application)->getStatusCode())->toBe($status)
        ->and($application->read)->toBe($status === 200 ? $json : '');
})->with([
    ['{"is_admin":true}', 403],
    ['{"name":"Ada"}', 200],
]);
