<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Psr15;

use Blackwall\Blackwall\Blackwall;
use Blackwall\Blackwall\Visit;
use Closure;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use SimpleXMLElement;
use stdClass;

/**
 * Put this outside the middleware that turns exceptions into responses, or it never sees a 404.
 */
final readonly class InspectRequests implements MiddlewareInterface
{
    /**
     * @param  (Closure(ServerRequestInterface): ?string)|null  $clientIp  Needed behind a proxy. The default is REMOTE_ADDR.
     * @param  (Closure(ServerRequestInterface): ?string)|null  $session  Returns the session ID, so blocks follow a visitor who changes address.
     * @param  (Closure(ServerRequestInterface, ResponseInterface): bool)|null  $routeMatched  Tells a missing record from an unknown URL. By default every 404 counts as an unknown URL.
     * @param  (Closure(ServerRequestInterface): list<string>)|null  $allowedFields  Returns the refused fields that this page accepts.
     */
    public function __construct(
        private Blackwall $blackwall,
        private ResponseFactoryInterface $responses,
        private ?Closure $clientIp = null,
        private ?Closure $session = null,
        private ?Closure $routeMatched = null,
        private ?Closure $allowedFields = null,
    ) {}

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $request = $this->withReadableBody($request);
        $visit = $this->visit($request);

        if ($this->blackwall->refuses($visit, fn (): array => $this->allowedFields instanceof Closure ? ($this->allowedFields)($request) : [])) {
            return $this->refusal();
        }

        $response = $handler->handle($request);

        if ($response->getStatusCode() === 404) {
            $this->blackwall->notFound(
                $visit,
                $this->routeMatched instanceof Closure && ($this->routeMatched)($request, $response),
            );
        }

        return $response;
    }

    /**
     * A 403 that carries the notice for AI agents, in a header and as the body. A cache must not keep it, or a CDN could
     * show one visitor's refusal to everyone.
     */
    private function refusal(): ResponseInterface
    {
        $response = $this->responses->createResponse(403)->withHeader('Cache-Control', 'no-store');

        foreach ($this->blackwall->refusalHeaders() as $name => $value) {
            $response = $response->withHeader($name, $value);
        }

        $text = $this->blackwall->refusalText();

        if ($text !== '') {
            $response->getBody()->write($text);
            $response = $response->withHeader('Content-Type', 'text/plain; charset=utf-8');
        }

        return $response;
    }

    private function visit(ServerRequestInterface $request): Visit
    {
        $address = $request->getServerParams()['REMOTE_ADDR'] ?? null;

        return new Visit(
            ip: $this->clientIp instanceof Closure
                ? ($this->clientIp)($request)
                : (is_string($address) ? $address : null),
            method: $request->getMethod(),
            path: $request->getUri()->getPath(),
            userAgent: $request->getHeaderLine('User-Agent'),
            // The query is added whole too, or a body field could hide a query field with the same parent.
            input: [...$request->getQueryParams(), ...$this->body($request), $request->getQueryParams()],
            headers: array_map(fn (array $values): string => implode(', ', $values), $request->getHeaders()),
            session: $this->session instanceof Closure ? ($this->session)($request) : null,
        );
    }

    /**
     * JSON is often decoded further in, so it is read here when nothing has parsed it yet.
     *
     * @return array<array-key, mixed>
     */
    private function body(ServerRequestInterface $request): array
    {
        $parsed = $request->getParsedBody();
        $stream = $request->getBody();

        if ($parsed !== null && $parsed !== []) {
            return $this->toArray((array) $parsed);
        }

        if (! $this->isJson($request)) {
            return [];
        }

        $decoded = json_decode((string) $stream, true);
        $stream->rewind();

        return is_array($decoded) ? $decoded : [];
    }

    /**
     * Some parsers give objects, and a field inside one would otherwise be missed.
     *
     * @param  array<array-key, mixed>  $values
     * @return array<array-key, mixed>
     */
    private function toArray(array $values): array
    {
        return array_map(
            fn (mixed $value): mixed => is_array($value) || $value instanceof stdClass || $value instanceof SimpleXMLElement
                ? $this->toArray((array) $value)
                : $value,
            $values,
        );
    }

    /**
     * Copies JSON that can be read only once, so it is checked and the application can still read it.
     */
    private function withReadableBody(ServerRequestInterface $request): ServerRequestInterface
    {
        $stream = $request->getBody();

        if ($stream->isSeekable() || ! $this->isJson($request) || ! in_array($request->getParsedBody(), [null, []], true)) {
            return $request;
        }

        $copy = $this->responses->createResponse()->getBody();

        while (! $stream->eof()) {
            $copy->write($stream->read(8192));
        }

        $copy->rewind();

        return $request->withBody($copy);
    }

    private function isJson(ServerRequestInterface $request): bool
    {
        return str_contains(strtolower($request->getHeaderLine('Content-Type')), 'json');
    }
}
