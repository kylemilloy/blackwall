<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Laravel;

use Blackwall\Blackwall\Visit;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Cookie\CookieValuePrefix;
use Illuminate\Encryption\MissingAppKeyException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Crypt;

final readonly class VisitFactory
{
    public function make(Request $request): Visit
    {
        return new Visit(
            ip: $request->ip(),
            method: $request->method(),
            path: $request->getPathInfo(),
            userAgent: (string) $request->userAgent(),
            // The query is added whole too, or a body field could hide a query field with the same parent.
            input: [...(array) $request->input(), $request->query->all()],
            headers: array_map(fn (array $values): string => implode(', ', $values), $request->headers->all()),
            session: $this->session($request),
        );
    }

    /**
     * Reads the session ID from its cookie, because the session has not started this early in the request.
     */
    private function session(Request $request): ?string
    {
        $name = Config::text('session.cookie') ?? '';
        $cookie = $request->cookies->get($name);

        if (! is_string($cookie) || $cookie === '') {
            return null;
        }

        // Once the cookie middleware has run, the value is already decrypted.
        if ($request->hasSession()) {
            return $request->session()->getId();
        }

        try {
            $value = Crypt::decrypt($cookie, false);

            return is_string($value) ? CookieValuePrefix::validate($name, $value, Crypt::getAllKeys()) : null;
        } catch (DecryptException|MissingAppKeyException) {
            return null;
        }
    }
}
