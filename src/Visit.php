<?php

declare(strict_types=1);

namespace Blackwall\Blackwall;

use SensitiveParameter;

/**
 * The parts of an incoming request Blackwall looks at, so it needs no particular framework.
 */
final readonly class Visit
{
    public string $path;

    /** @var array<array-key, string> Keyed by lower-case name. PHP turns a name made of digits into a number. */
    public array $headers;

    public ?string $token;

    /** @var list<string> Fingerprints of the session and token, which stay the same when the visitor changes address. */
    public array $identities;

    /**
     * @param  string|null  $ip  The visitor's address, worked out after any trusted proxy.
     * @param  string  $path  The path only: a query string can hold secrets and would be logged.
     * @param  array<array-key, mixed>  $input  Query and body fields together.
     * @param  array<array-key, string>  $headers
     * @param  string|null  $session  The session ID, if there is one.
     */
    public function __construct(
        public ?string $ip,
        public string $method,
        string $path,
        public string $userAgent = '',
        #[SensitiveParameter]
        public array $input = [],
        #[SensitiveParameter]
        array $headers = [],
        #[SensitiveParameter]
        ?string $session = null,
    ) {
        $this->path = ltrim(rawurldecode($path), '/');
        $this->headers = array_change_key_case($headers);
        $this->token = preg_match('/^Bearer\s+(\S+)/i', $this->headers['authorization'] ?? '', $match) === 1 ? $match[1] : null;
        $this->identities = array_map(
            fn (string $secret): string => hash('sha256', $secret),
            // PHP's session_id() is empty without a session, and one block would then cover everyone who has none.
            array_values(array_filter([$session, $this->token], fn (?string $secret): bool => $secret !== null && $secret !== '')),
        );
    }

    /**
     * @param  list<string>  $fields
     * @return list<string>
     */
    public function texts(array $fields): array
    {
        return array_values(array_filter(array_intersect_key($this->input, array_flip($fields)), is_string(...)));
    }

    /**
     * Like texts(), but also finds fields inside others, such as `user[email]`.
     *
     * @param  list<string>  $fields
     * @return list<string>
     */
    public function nestedTexts(array $fields): array
    {
        $input = $this->input;
        $found = [];

        array_walk_recursive($input, function (mixed $value, int|string $key) use (&$found, $fields): void {
            if (is_string($value) && in_array($key, $fields, true)) {
                $found[] = $value;
            }
        });

        return $found;
    }

    public function contains(#[SensitiveParameter] string $secret): bool
    {
        if ($secret === '') {
            return false;
        }

        $input = $this->input;
        $basic = preg_match('/^Basic\s+(\S+)/i', $this->headers['authorization'] ?? '', $match) === 1 ? (string) base64_decode($match[1], true) : '';
        $found = array_any([$this->path, $basic, ...array_values($this->headers)], fn (string $value): bool => str_contains($value, $secret));

        array_walk_recursive($input, function (mixed $value) use (&$found, $secret): void {
            $found = $found || (is_string($value) && str_contains($value, $secret));
        });

        return $found;
    }

    /**
     * True for a JSON Web Token that says it is not signed, which no real client sends.
     */
    public function hasUnsignedToken(): bool
    {
        $header = json_decode((string) base64_decode(strtr(explode('.', (string) $this->token)[0], '-_', '+/'), true), true);

        return is_array($header) && is_string($header['alg'] ?? null) && strtolower($header['alg']) === 'none';
    }

    /**
     * True when a web page may have picked the URL and fields, for example with an image that points here. Browsers
     * say so in headers a page cannot change, but scripts can fake them.
     */
    public function mayBeEmbedded(): bool
    {
        return in_array($this->headers['sec-fetch-site'] ?? '', ['cross-site', 'same-site'], true)
            || ! in_array($this->headers['sec-fetch-dest'] ?? '', ['', 'document', 'empty'], true);
    }

    /**
     * True for a link opened from an email or chat, a bookmark or a typed address. Scripts can fake this too.
     */
    public function isOpenedLink(): bool
    {
        return in_array(strtoupper($this->method), ['GET', 'HEAD'], true) && ($this->headers['sec-fetch-site'] ?? '') === 'none';
    }

    /**
     * Only the parts of the request that a web page cannot pick for its visitor.
     */
    public function withoutPageInput(): self
    {
        return new self($this->ip, $this->method, '', $this->userAgent, [], array_diff_key($this->headers, ['referer' => '', 'origin' => '']));
    }

    /**
     * @param  list<string>  $secrets  Kept out of what is logged.
     * @return array<string, string>
     */
    public function context(#[SensitiveParameter] array $secrets = []): array
    {
        return [
            'method' => $this->method,
            'path' => mb_substr(str_replace($secrets, '[planted key]', $this->path), 0, 200),
            'user_agent' => mb_substr(str_replace($secrets, '[planted key]', $this->userAgent), 0, 200),
        ];
    }
}
