<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Laravel;

use Blackwall\Blackwall\Laravel\Http\Middleware\AllowFields;
use Illuminate\Http\Request;
use Illuminate\Routing\Router;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;

/**
 * Finds the fields a route accepts. Blackwall runs before Laravel has picked the route, so this looks it up early.
 */
final readonly class AllowedFields
{
    public function __construct(private Router $router) {}

    /**
     * @return list<string>
     */
    public function for(Request $request): array
    {
        try {
            $route = $this->router->getRoutes()->match($request);
        } catch (HttpExceptionInterface) {
            return []; // No such page, so nothing is allowed.
        }

        // Controller middleware is left out, because reading it can create the controller before the session starts.
        $middleware = $this->router->resolveMiddleware($route->middleware(), $route->excludedMiddleware());
        $fields = [];

        foreach ($middleware as $name) {
            if (is_string($name) && str_starts_with($name, AllowFields::class.':')) {
                $fields = [...$fields, ...explode(',', substr($name, strlen(AllowFields::class) + 1))];
            }
        }

        return array_map(trim(...), $fields);
    }
}
