<?php

declare(strict_types=1);

namespace Blackwall\Blackwall;

/**
 * Signs of ARTEX, its renamed copies and linked tools in web requests, from the rules and indicators
 * published at https://stopartex.com/detection and https://stopartex.com/iocs on 31 December 2026.
 */
final class Signatures
{
    /** Longer values are cut, so a huge header cannot make matching slow. */
    private const int LONGEST = 1024;

    private const array STRONG_USER_AGENTS = [
        '(?:^|[^a-z])(?:artex|artx)(?:$|[^a-z]|recon|verify|probe|fleet)',
        'antifox/1\.0',
        '(?:antifox|artifex|pojun|prtseek|scopeweaver|wsartex)-enrich',
        'ycode-recon/|prtseek/[0-9]|artifex-ct-subs|verify-i[0-9]{3}',
    ];

    private const array WEAK_USER_AGENTS = [
        'spa-api-recon|norma/[0-9]|reconprobe/|infra-hunt/|recon-audit|scopeweaver|pentest-probe|authorized-pentest',
        '\((?:security-testing; authorized|security-assessment; read-only)\)|authorized-security-research|research-readonly|authorized external surface',
        'pterodactylscan|edgefinger|cloud-bucket-osint|https-evidence-collector|origin-probe-80|c211-(?:gitprobe|readonly-fp|sweep)',
        '(?:^|[^a-z0-9])(?:calib3|br3|corpus_microspray|breachbrute|azure-toolkit|enricher)/[0-9]',
        '(?:-enrich(?:-passive)?|-assessment|assessment-probe)/[0-9]',
        // Not from the site: the default names of sqlmap and ffuf, which approved scans use too.
        '(?:^|[^a-z0-9])sqlmap/[0-9]|fuzz faster u fool',
        '(?:moonfall|gondar|hawkeye|jingwei)[- ]|\((?:juevei|kaiyang)\)|forang-dirscan|passivescope|ns5-ai-native-scan',
    ];

    private const array STRONG_PATHS = [
        '/[z_]*artx(?:[-_]?(?:bogus|nonexist|i?[0-9]{4})|[-_](?:probe[-_]|i[0-9]{3}))',
        '/[z_]*artx(?:[0-9]{3,5}[-_](?:probe|not[-_]?found)|[0-9][a-z]{1,3}[0-9])',
        '/_i[0-9]{3,6}_probe',
        '/[z_]*artx[-_]?[a-z]?[0-9]+[a-z]?\.(?:asp|ashx|php|jsp)',
        '/(?:__)?artex[-_]?(?:nonexistent|no_such|nullaction|probe-[0-9])',
        '/artex(?:_(?:sh|t|p[0-9])|[0-9]{4,}[a-z]?)\.(?:asp|ashx|php|jsp)',
    ];

    private const array WEAK_PATHS = [
        '/zzz-(?:exec|fetch)(?:$|/)',
        '/(?:litellm|oneapi|newapi)\.db$',
        '/c2/[0-9a-f]{32}/(?:register|poll|result)$',
    ];

    private const array STRONG_ACCOUNTS = [
        'arte?xprobe|artex_backdoor',
        '(?:^|[^a-z0-9])artex-i[0-9]+',
        '(?:^|[^a-z0-9])zz[\w.]{0,60}(?:no_such|nonexistent)',
    ];

    private const array WEAK_ACCOUNTS = [
        'qa_probe_',
        '(?:^|[^a-z0-9])i[0-9]{2,6}probe[0-9]{10}',
        '(?:^|[^a-z0-9])zz+[-_]?(?:probe|pentest)',
    ];

    /** Unlocks a web shell the agents planted, so a match can mean they are already in. */
    private const string WEB_SHELL_HEADER = 'x-artx-key';

    /** A scanner run by researchers to find ARTEX servers. */
    private const string RESEARCH_SCANNER = 'artex-detector';

    public static function hasWebShellKey(Visit $visit): bool
    {
        return isset($visit->headers[self::WEB_SHELL_HEADER]);
    }

    /**
     * @param  list<string>  $accountInputs
     */
    public static function strong(Visit $visit, array $accountInputs): ?string
    {
        $agent = str_contains(strtolower($visit->userAgent), self::RESEARCH_SCANNER) ? '' : $visit->userAgent;

        return self::match(self::STRONG_USER_AGENTS, $agent)
            ?? self::match(self::STRONG_PATHS, "/{$visit->path}")
            ?? self::match(self::STRONG_ACCOUNTS, ...$visit->texts($accountInputs));
    }

    /**
     * @param  list<string>  $accountInputs
     * @return list<string> At most one for each part of the request, so one odd value is one sign.
     */
    public static function weak(Visit $visit, array $accountInputs): array
    {
        [$code, $state] = [$visit->input['code'] ?? null, $visit->input['state'] ?? null];

        return array_values(array_filter([
            self::match(self::WEAK_USER_AGENTS, $visit->userAgent),
            self::match(self::WEAK_PATHS, "/{$visit->path}"),
            self::match(self::WEAK_ACCOUNTS, ...$visit->texts($accountInputs)),
            $code === 'AAAA' && is_string($state) && str_starts_with($state, 'notvalidb64') ? 'fake sign-in callback' : null,
        ], is_string(...)));
    }

    /**
     * @param  list<string>  $patterns
     */
    private static function match(array $patterns, string ...$values): ?string
    {
        foreach ($values as $value) {
            if (preg_match('#'.implode('|', $patterns).'#i', substr($value, 0, self::LONGEST), $match) === 1) {
                return strtolower(trim($match[0], " /(;\t"));
            }
        }

        return null;
    }
}
