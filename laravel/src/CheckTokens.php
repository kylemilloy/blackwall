<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Laravel;

use Blackwall\Blackwall\Blackwall;
use Blackwall\Blackwall\Contracts\Driver;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use SensitiveParameter;

/**
 * Lets blackwall:check touch honeypots without being blocked. Blackwall answers these requests itself and they never reach
 * the application, so a leaked token does not let anyone in.
 */
final readonly class CheckTokens
{
    public const string HEADER = 'X-Blackwall-Check';

    public function __construct(
        private Driver $driver,
        private Blackwall $blackwall,
        private VisitFactory $visits,
    ) {}

    public function create(int $seconds): string
    {
        $token = implode('-', str_split(bin2hex(random_bytes(16)), 4));

        $this->driver->store()->add($this->key($token), $seconds);

        return $token;
    }

    /**
     * Null when the request has no valid token, so it is inspected like any other.
     */
    public function answer(Request $request): ?JsonResponse
    {
        $token = $request->headers->get(self::HEADER);

        if ($token === null || ! rescue(fn (): bool => $this->driver->store()->has($this->key($token)), false)) {
            return null;
        }

        return new JsonResponse(['blackwall' => [
            'address' => $request->ip(),
            'honeypot' => $this->blackwall->isHoneypot($this->visits->make($request)),
        ]], headers: ['Cache-Control' => 'no-store']);
    }

    private function key(#[SensitiveParameter] string $token): string
    {
        return 'check-token:'.hash('sha256', $token);
    }
}
