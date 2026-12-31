<?php

declare(strict_types=1);

use Blackwall\Blackwall\Blackwall;
use Blackwall\Blackwall\HoneypotPaths;

return [

    /*
    |--------------------------------------------------------------------------
    | Blackwall Switch
    |--------------------------------------------------------------------------
    |
    | Turns Blackwall on or off. Only false or 0 turns it off, so a typing
    | mistake leaves it on. In this file, "refuse" means one request gets a
    | 403, and "block" means the visitor is kept out for a while.
    |
    */

    'enabled' => ! in_array(env('BLACKWALL_ENABLED', true), [false, '0'], true),

    /*
    |--------------------------------------------------------------------------
    | Storage Driver
    |--------------------------------------------------------------------------
    |
    | Where blocked visitors and counters are kept. The settings for each
    | driver are below.
    |
    | Supported: "database", "cache", "file"
    |
    */

    'driver' => env('BLACKWALL_DRIVER', 'database'),

    /*
    |--------------------------------------------------------------------------
    | Driver Settings
    |--------------------------------------------------------------------------
    |
    | The database is shared by all servers and survives a cache clear, but
    | needs "php artisan migrate" first. The cache is fastest, but all servers
    | must share it and clearing it lets everyone back in. Files suit a single
    | server.
    |
    */

    'drivers' => [
        'database' => [
            'connection' => env('BLACKWALL_DB_CONNECTION'), // null uses the default connection
            'prefix' => 'blackwall_',
        ],

        'cache' => [
            'store' => env('BLACKWALL_CACHE_STORE'), // null uses the default store
            'prefix' => 'blackwall:',
        ],

        'file' => [
            'path' => storage_path('framework/blackwall'),
            'prefix' => '',
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Trusted Addresses
    |--------------------------------------------------------------------------
    |
    | Visitors that are never checked, such as offices, monitoring and booked
    | penetration tests. Use addresses or CIDR ranges, separated by commas in
    | your environment file.
    |
    */

    'trusted_ips' => array_values(array_filter(array_map(trim(...), explode(',', (string) env('BLACKWALL_TRUSTED_IPS', ''))))),

    /*
    |--------------------------------------------------------------------------
    | Trusted Paths
    |--------------------------------------------------------------------------
    |
    | Pages that are never checked, such as health checks and payment
    | webhooks. "*" stands for anything, slashes included, so "webhook/*"
    | covers "webhook/stripe" but not "webhook" itself.
    |
    */

    'trusted_paths' => ['up'],

    /*
    |--------------------------------------------------------------------------
    | Block Times
    |--------------------------------------------------------------------------
    |
    | How long a visitor stays blocked for each reason, in seconds. ARTEX
    | names and honeypots earn a week, and everything else a day.
    |
    */

    'block_for' => [
        'artex' => 604_800,           // used a name or web shell key that belongs to ARTEX: a week
        'honeypot' => 604_800,        // touched something in "honeypot" below: a week
        'failed_logins' => 86_400,    // failed to sign in to many accounts: a day
        'missing_pages' => 86_400,    // guessed many URLs quickly: a day
        'weak_signs' => 86_400,       // gave several weak signs: a day
    ],

    /*
    |--------------------------------------------------------------------------
    | Recording
    |--------------------------------------------------------------------------
    |
    | Counts how often each address sets off a strong or weak signal, one row
    | for each address, signal and day. See them with "blackwall:hits" or the
    | SignalHit model. The table uses the "database" driver's connection and
    | prefix, whichever driver you use.
    |
    | Null records with the "database" driver only, as the others may have no
    | database. Set it to true to record anyway, then migrate.
    |
    | Addresses are personal data in many countries, so rows are deleted after
    | this many days.
    |
    */

    'recording' => [
        'enabled' => env('BLACKWALL_RECORDING'),
        'keep_days' => 90,
    ],

    /*
    |--------------------------------------------------------------------------
    | Log Channel
    |--------------------------------------------------------------------------
    |
    | The log channel Blackwall writes to. Null uses your default channel.
    |
    */

    'log_channel' => env('BLACKWALL_LOG_CHANNEL'),

    /*
    |--------------------------------------------------------------------------
    | Breach Alert
    |--------------------------------------------------------------------------
    |
    | How loudly to log a visitor using the key to a web shell ARTEX plants,
    | because you may already be breached. True means "critical", and false
    | does not log it. The visitor is always blocked.
    |
    | Supported: true, false, "critical", "error", "warning"
    |
    */

    'breach_alert' => env('BLACKWALL_BREACH_ALERT', true),

    /*
    |--------------------------------------------------------------------------
    | Refused Fields
    |--------------------------------------------------------------------------
    |
    | Form fields visitors should not send, refused on every route. Add your
    | own after the defaults, such as "role". On a route that needs one, allow
    | it with the "blackwall.allowed_fields:role" middleware.
    |
    */

    'refused_fields' => [
        ...Blackwall::REFUSED_FIELDS, // is_admin, is_superuser, is_super_admin
    ],

    /*
    |--------------------------------------------------------------------------
    | Honeypot
    |--------------------------------------------------------------------------
    |
    | Bait. Nobody has a good reason to touch these, so one touch blocks. Each
    | line is a group listed in the HoneypotPaths class. Add your own paths
    | after them, and remove any your application really serves, such as with
    | ...array_diff(HoneypotPaths::ARCHIVES, ['release.zip']).
    |
    | Accounts are fake sign-in names you planted, and keys are fake API keys
    | or passwords, which should be long and random. Each takes a list, or the
    | full path of a text file with one on each line.
    |
    */

    'honeypot' => [
        'paths' => [
            ...HoneypotPaths::SECRETS,         // .env, .git/*, .aws/*, credentials.json and similar
            ...HoneypotPaths::CONFIG,          // app.yaml, bootstrap.yml, tmp/config.json and similar
            ...HoneypotPaths::ARCHIVES,        // backup.zip, dist.zip, old.zip and similar
            ...HoneypotPaths::DATABASES,       // backup.sql, dump.sql and similar
            ...HoneypotPaths::SERVERS,         // docker-compose.yml, kubernetes/*.yaml and similar
            ...HoneypotPaths::BUILDS,          // build.yaml, Procfile, launchSettings.json and similar
            ...HoneypotPaths::DEBUG,           // fpm-status, phpinfo.php, actuator/env and similar
            ...HoneypotPaths::EXPLOITS,        // web shells and known ways in
            ...HoneypotPaths::FOLDERS,         // kubernetes/, sql/, gcp/ and similar, but not pages below them
            ...HoneypotPaths::WORDPRESS,       // wp-content/*.php and similar
            ...HoneypotPaths::WORDPRESS_ADMIN, // wp-admin/*, wp-login.php and similar
            // 'your-own/*',
        ],
        'accounts' => env('BLACKWALL_HONEYPOT_ACCOUNTS') ?: [],
        'keys' => env('BLACKWALL_HONEYPOT_KEYS') ?: [],
    ],

    /*
    |--------------------------------------------------------------------------
    | Linked Visits
    |--------------------------------------------------------------------------
    |
    | What happens when another site or a link sends someone to a honeypot
    | path, or to a URL with an ARTEX name in it. They may be innocent, so
    | "refuse" gives them a 403, and following a link counts as one weak
    | sign.
    |
    | "block" also blocks them. That catches scripts that pretend, but lets
    | other sites get your visitors blocked.
    |
    | Supported: "refuse", "block"
    |
    */

    'linked_visits' => 'refuse',

    /*
    |--------------------------------------------------------------------------
    | Notice For AI Agents
    |--------------------------------------------------------------------------
    |
    | Every refusal carries a notice for AI agents, in a header with a tempting
    | name and as the 403 message. It tells an agent it is not on an
    | authorised test, and gives one that still believes it is a URL to check.
    | Requesting that URL, or sending the notice back in a header, blocks for
    | a week and tells you an AI agent read it. "{path}" in the text becomes
    | the URL. Only refused visitors see it.
    |
    | Set "notice" to false to turn off the notice and the URL. Any key you
    | leave out keeps its default.
    |
    */

    'notice' => [
        'text' => Blackwall::NOTICE,
        'header' => Blackwall::NOTICE_HEADER, // X-Internal-Api-Key
        'path' => Blackwall::NOTICE_PATH,     // .well-known/security-verify
    ],

    /*
    |--------------------------------------------------------------------------
    | Missing Pages
    |--------------------------------------------------------------------------
    |
    | Limits on asking for URLs that do not exist. Only different URLs count,
    | so refreshing one missing page counts once. A missing record on a real
    | route, such as "/posts/999", never counts.
    |
    */

    'missing_pages' => [
        'block_at' => 50,       // this many different URLs...
        'window_seconds' => 60, // ...within this time blocks
        'suspicious_at' => 20,  // this many, within the "weak_signs" time, is one weak sign
        'ignored_paths' => ['build/*'],
    ],

    /*
    |--------------------------------------------------------------------------
    | Failed Logins
    |--------------------------------------------------------------------------
    |
    | Limits on failing to sign in to many different accounts. The account
    | fields are what your sign-in form calls the account.
    |
    */

    'failed_logins' => [
        'block_at' => 10,        // this many accounts from one visitor...
        'window_seconds' => 600, // ...within this time blocks. Any slower, it is one weak sign
        'report_at' => 50,       // this many across all visitors, within the same time, is logged but blocks nobody
        'account_fields' => ['email', 'username', 'phone'], // what your sign-in form calls the account
    ],

    /*
    |--------------------------------------------------------------------------
    | Weak Signs
    |--------------------------------------------------------------------------
    |
    | Evidence that may be innocent by itself, such as a scanner's name, so it
    | takes several different signs within this time to block a visitor.
    |
    */

    'weak_signs' => [
        'block_at' => 2,
        'window_seconds' => 86_400,
    ],

    /*
    |--------------------------------------------------------------------------
    | Outgoing Requests
    |--------------------------------------------------------------------------
    |
    | Requests your own application makes with Laravel's HTTP client. An
    | attacker who can choose a URL your server fetches could steal its cloud
    | credentials, or send your data to a site they control.
    |
    | Refused hosts are never called, even if allowed. Once allowed hosts is
    | set, such as ["api.stripe.com", "*.amazonaws.com"], every other host is
    | refused too, which is safest. An empty list allows none.
    |
    | While it is null, each host you call is logged once a day so you can
    | build the list.
    |
    */

    'outgoing_requests' => [
        'enabled' => true,
        'refused_hosts' => [
            ...Blackwall::REFUSED_HOSTS, // cloud metadata addresses, webhook.site and similar
        ],
        'allowed_hosts' => null,
    ],

];
