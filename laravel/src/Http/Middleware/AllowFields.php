<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Laravel\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Marks a route that accepts fields refused everywhere else. It does nothing when it runs, because InspectRequests has
 * already read it from the route by then.
 */
final readonly class AllowFields
{
    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        return $next($request);
    }
}
