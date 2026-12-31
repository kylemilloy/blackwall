<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Laravel\Http\Middleware;

use Blackwall\Blackwall\Blackwall;
use Blackwall\Blackwall\Laravel\AllowedFields;
use Blackwall\Blackwall\Laravel\CheckTokens;
use Blackwall\Blackwall\Laravel\SetupWarnings;
use Blackwall\Blackwall\Laravel\VisitFactory;
use Closure;
use Illuminate\Contracts\Container\Container;
use Illuminate\Http\Request;
use Illuminate\Routing\Route;
use Symfony\Component\HttpFoundation\Response;

final readonly class InspectRequests
{
    /**
     * Everything is made on use. If Blackwall is set up wrongly, making it in the constructor would throw a second
     * time in terminate(), where nothing handles it.
     */
    public function __construct(private Container $container) {}

    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        $answer = $this->container->make(CheckTokens::class)->answer($request);

        if ($answer instanceof Response) {
            return $answer;
        }

        $blackwall = $this->container->make(Blackwall::class);
        $refused = $blackwall->refuses(
            $this->container->make(VisitFactory::class)->make($request),
            fn (): array => $this->container->make(AllowedFields::class)->for($request),
        );

        // The application's own 403 page shows the notice as the message, and JSON answers carry it as "message".
        abort_if($refused, 403, $blackwall->refusalText(), $blackwall->refusalHeaders());

        return $next($request);
    }

    /**
     * Runs after the response is sent, so none of this slows a visitor down.
     */
    public function terminate(Request $request, Response $response): void
    {
        if (! $this->container->resolved(Blackwall::class)) {
            return;
        }

        $this->container->make(SetupWarnings::class)->check($request);

        if ($response->getStatusCode() !== 404) {
            return;
        }

        $route = $request->route();

        $this->container->make(Blackwall::class)->notFound(
            $this->container->make(VisitFactory::class)->make($request),
            routeMatched: $route instanceof Route && ! $route->isFallback,
        );
    }
}
