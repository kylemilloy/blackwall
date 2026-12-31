<?php

declare(strict_types=1);

namespace Blackwall\Blackwall;

use Blackwall\Blackwall\Exceptions\Misconfigured;
use Blackwall\Blackwall\Support\Host;
use Blackwall\Blackwall\Support\IpAddress;
use SensitiveParameter;

final readonly class Settings
{
    /** What each kind of block is for, and how many seconds it lasts. */
    public const array BLOCK_FOR = [
        'artex' => 604_800,
        'honeypot' => 604_800,
        'failed_logins' => 86_400,
        'missing_pages' => 86_400,
        'weak_signs' => 86_400,
    ];

    public const array LINKED_VISITS = ['refuse', 'block'];

    /** Requested to learn what "not found" looks like, just before real guesses start. */
    public const string MADE_UP_NAME = '#(?:^|/)zz[^/]*|non[-_]?existent|does[-_]?not[-_]?exist|no[-_]such#i';

    /** @var array<string, int> */
    public array $blockFor;

    /** @var list<string> */
    public array $refusedHosts;

    /** @var list<string>|null */
    public ?array $allowedHosts;

    /** @var list<string> */
    public array $honeypotAccounts;

    /** @var list<string> */
    public array $honeypotKeys;

    /** The notice sent with each refusal, with its URL filled in. Null when it is turned off. */
    public ?string $notice;

    public string $noticePath;

    /**
     * @param  bool  $enabled  True blocks. False does nothing at all.
     * @param  list<string>  $trustedIps  Addresses or CIDR ranges that are never inspected.
     * @param  list<string>  $trustedPaths  Paths that are never inspected or blocked.
     * @param  array<string, int>  $blockFor  Seconds for each kind of block in BLOCK_FOR. Any left out keep their default.
     * @param  list<string>  $refusedFields  Refused everywhere, so leave out names some screens need.
     * @param  list<string>  $honeypotPaths  Paths that block on the first request.
     * @param  list<string>|string  $honeypotAccounts  Accounts you planted that nobody should sign in to, or a text file
     *                                                 with one on each line.
     * @param  list<string>|string  $honeypotKeys  Fake keys you planted that nobody should send, or a text file as above.
     * @param  string  $linkedVisits  What happens when another site or an opened link sends a visitor to a honeypot path
     *                                or an ARTEX name: "refuse" the request only, or also "block" the visitor.
     * @param  int  $weakSignsBlockAt  How many different weak signs block a client.
     * @param  int  $weakSignsWindow  How long signs are remembered. A day catches attackers who go slowly.
     * @param  int  $missingPagesBlockAt  Different unknown URLs in the missing pages window that block by themselves.
     * @param  int  $missingPagesSuspiciousAt  Different unknown URLs in the weak signs window that count as one sign.
     * @param  list<string>  $missingPagesIgnoredPaths  Paths that never count as guesses, such as built assets.
     * @param  int  $failedLoginsBlockAt  Accounts one client may fail to sign in to, in either window.
     * @param  int  $failedLoginsReportAt  The same across all clients. Reported only.
     * @param  list<string>  $refusedHosts  Hosts the application may never call, even if they are allowed below.
     * @param  list<string>|null  $allowedHosts  When set, the only hosts the application may call. Null allows any other.
     * @param  list<string>  $accountInputs  Fields checked for names ARTEX gives its accounts.
     * @param  string|null  $notice  Sent with each refusal for AI agents to read, where {path} becomes the notice's URL.
     *                               Null turns off the notice and the URL.
     * @param  string  $noticeHeader  The response header that carries the notice.
     * @param  string  $noticePath  The URL the notice asks an agent to request. Requesting it blocks for a week.
     */
    public function __construct(
        public bool $enabled = true,
        public array $trustedIps = [],
        public array $trustedPaths = [],
        array $blockFor = [],
        public array $refusedFields = Blackwall::REFUSED_FIELDS,
        public array $honeypotPaths = Blackwall::HONEYPOT_PATHS,
        array|string $honeypotAccounts = [],
        #[SensitiveParameter]
        array|string $honeypotKeys = [],
        public string $linkedVisits = 'refuse',
        public int $weakSignsBlockAt = 2,
        public int $weakSignsWindow = 86_400,
        public int $missingPagesBlockAt = 50,
        public int $missingPagesWindow = 60,
        public int $missingPagesSuspiciousAt = 20,
        public array $missingPagesIgnoredPaths = ['build/*'],
        public int $failedLoginsBlockAt = 10,
        public int $failedLoginsWindow = 600,
        public int $failedLoginsReportAt = 50,
        array $refusedHosts = Blackwall::REFUSED_HOSTS,
        ?array $allowedHosts = null,
        public array $accountInputs = ['name', 'first_name', 'last_name', 'username', 'login', 'email'],
        public string $madeUpName = self::MADE_UP_NAME,
        ?string $notice = Blackwall::NOTICE,
        public string $noticeHeader = Blackwall::NOTICE_HEADER,
        string $noticePath = Blackwall::NOTICE_PATH,
    ) {
        $this->noticePath = trim($noticePath, '/');
        $this->notice = $notice === null ? null : str_replace('{path}', "/{$this->noticePath}", $notice);

        $this->blockFor = [...self::BLOCK_FOR, ...$blockFor];
        $this->refusedHosts = array_map(Host::normalize(...), $refusedHosts);
        $this->allowedHosts = $allowedHosts === null ? null : array_map(Host::normalize(...), $allowedHosts);
        $this->honeypotAccounts = $this->entries('honeypotAccounts', $honeypotAccounts);
        $this->honeypotKeys = $this->entries('honeypotKeys', $honeypotKeys);

        if (! in_array($linkedVisits, self::LINKED_VISITS, true)) {
            throw new Misconfigured("Blackwall: linkedVisits must be \"refuse\" or \"block\", not \"{$linkedVisits}\".");
        }

        $unknown = array_diff_key($blockFor, self::BLOCK_FOR);

        if ($unknown !== []) {
            throw new Misconfigured('Blackwall: there is no kind of block called ['.implode(', ', array_keys($unknown)).'].');
        }

        foreach ($trustedIps as $range) {
            if (! IpAddress::isRange($range)) {
                throw new Misconfigured("Blackwall: [{$range}] in the trusted addresses is not an address or CIDR range.");
            }
        }

        /** @var array<string, mixed> $numbers */
        $numbers = [
            ...array_combine(array_map(fn (string $kind): string => "blockFor.{$kind}", array_keys($this->blockFor)), $this->blockFor),
            'weakSignsBlockAt' => $weakSignsBlockAt,
            'weakSignsWindow' => $weakSignsWindow,
            'missingPagesBlockAt' => $missingPagesBlockAt,
            'missingPagesWindow' => $missingPagesWindow,
            'missingPagesSuspiciousAt' => $missingPagesSuspiciousAt,
            'failedLoginsBlockAt' => $failedLoginsBlockAt,
            'failedLoginsWindow' => $failedLoginsWindow,
            'failedLoginsReportAt' => $failedLoginsReportAt,
        ];

        foreach ($numbers as $name => $value) {
            if (! is_int($value) || $value < 1) {
                throw new Misconfigured("Blackwall: {$name} must be a whole number, 1 or more.");
            }
        }

        // A header holds one line of plain text, and a short notice would match ordinary requests that contain it.
        if ($this->notice !== null && preg_match('/^[\x20-\x7E]{40,}$/D', $this->notice) !== 1) {
            throw new Misconfigured('Blackwall: notice must be one line of plain ASCII text, 40 characters or more.');
        }

        if (preg_match('/^[!#$%&\'*+.^_`|~0-9A-Za-z-]+$/D', $noticeHeader) !== 1) {
            throw new Misconfigured("Blackwall: [{$noticeHeader}] is not a valid header name for the notice.");
        }

        if ($this->noticePath === '') {
            throw new Misconfigured('Blackwall: noticePath must be a path, such as ".well-known/security-verify".');
        }

        if (@preg_match($madeUpName, '') === false) {
            throw new Misconfigured("Blackwall: madeUpName is not a valid pattern: {$madeUpName}");
        }
    }

    /**
     * The value is left out of the error, because someone may have put the keys themselves there.
     *
     * @param  list<string>|string  $entries
     * @return list<string>
     */
    private function entries(string $name, #[SensitiveParameter] array|string $entries): array
    {
        $isFile = is_string($entries);

        if ($isFile) {
            $entries = is_file($entries) ? @file($entries) : false;
        }

        if ($entries === false) {
            throw new Misconfigured("Blackwall: {$name} must be a list, or the full path of a text file it can read with one entry on each line.");
        }

        // Some Windows editors start a text file with an invisible mark.
        $entries = array_map(fn (string $entry): string => trim(str_replace("\u{FEFF}", '', $entry)), $entries);
        $entries = array_values(array_filter($entries, fn (string $entry): bool => $entry !== ''));

        if ($isFile && $entries === []) {
            throw new Misconfigured("Blackwall: the text file for {$name} is empty.");
        }

        return $entries;
    }
}
