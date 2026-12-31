<?php

declare(strict_types=1);

namespace Blackwall\Blackwall;

use Blackwall\Blackwall\Exceptions\OutboundRequestBlocked;
use Psr\Http\Message\RequestInterface;

/**
 * Checks outgoing PSR-7 requests. With Guzzle, push `Middleware::mapRequest($guard)` onto the handler stack.
 */
final readonly class OutboundGuard
{
    public function __construct(private Blackwall $blackwall) {}

    public function __invoke(RequestInterface $request): RequestInterface
    {
        $host = $request->getUri()->getHost();

        if ($this->blackwall->refusesHost($host)) {
            throw OutboundRequestBlocked::to($host);
        }

        return $request;
    }
}
