# Blackwall

Middleware that spots AI-driven attackers such as ARTEX, refuses the request and keeps them out. It works in any
PHP application.

It is one layer, meant to sit behind a WAF, patching and tight network rules. It looks for how ARTEX behaves, not
for SQL injection or XSS strings. The patterns come from [StopARTEX](https://stopartex.com/ttps), as published on
31 December 2026.

This repo holds one package per folder, each with its own `composer.json`, so you install only what you use:

| Package | Folder | |
|---|---|---|
| `blackwall/blackwall` | the root, with its code in `src/` | The core. No framework needed |
| `blackwall/blackwall-laravel` | [`laravel/`](laravel) | Laravel wrapper. Brings the core with it, and records who sets off each signal |

Using Laravel? Go straight to [its README](laravel/README.md).

## How it decides

**A strong sign blocks on the first request**, so going slowly or changing address does not help:

| Signal | What sets it off |
|---|---|
| `web_shell_key` | The `X-Artx-Key` header. **Your server may already be breached**, see below |
| `artex_marker` | A user agent, URL or account name used by ARTEX or a renamed copy |
| `honeypot` | A request for `.env`, `.git/config`, `old.zip`, `/kubernetes/` and similar, or for an account or key you planted. A link opened from an email or chat is refused, but needs a second sign to block |
| `path_guessing` | 50 different unknown URLs in a minute. Refreshing one missing page counts once |
| `password_spraying` | Failed sign-ins to 10 different accounts in 10 minutes |
| `notice_followed` | A request for the URL in the [notice for AI agents](#tell-ai-agents-to-stop), or a request that sends the notice back in a header |

**A weak sign needs a second, different one within a day**, because each has innocent explanations:

| Signal | What sets it off |
|---|---|
| `linked_tool` | A tool often used alongside ARTEX, sqlmap or ffuf under its default name, or a fake sign-in callback |
| `made_up_name` | A missing page with a name like `zz_test` or `nonexistent` |
| `slow_path_guessing` | 20 different unknown URLs in a day |
| `slow_password_spraying` | Failed sign-ins to 10 different accounts in a day |
| `privileged_field` | Sending `is_admin` or similar. That request is refused, except on pages you allow it on |
| `unsigned_token` | A bearer token that says it has no signature |

Two more never block a visitor: `distributed_password_spraying` (50 accounts in 10 minutes, from any address) is
reported, and `outbound_request` (your application calling a cloud metadata address or a site such as
webhook.site) is reported and the call refused. Set `allowedHosts` to refuse every host you have not listed, which is safer.

**Blocks cover the address, the session and the bearer token**, so a visitor who changes only one is still out. If many
people send the same token, one attacker using it blocks all of them, so do not ship a shared token in a browser app.
They last a week for ARTEX's own names and for honeypots, and a day for everything else. Change that with `blockFor`.
A block never lasts forever, because addresses change hands. An IPv6 block covers the whole /64.

**Another site should not be able to get your visitors blocked**, for example with an image that points at your
`/.env`. Browsers say when a web page caused a request. A bad URL or field in one is refused, but does not count
against the visitor. This needs HTTPS and a browser from March 2023 or later. Bad headers and failed sign-ins always count,
because a script could otherwise fake its way out of a block. Protect your sign-in forms with CSRF tokens, and list only
sites you trust in your CORS settings.

An opened link to a honeypot, or to a URL with an ARTEX name in it, is refused and counts as one weak sign. To block at
once in all these cases, set `linkedVisits: 'block'`. Scripts can then no longer fake their way past a honeypot, but **any site
could get your visitors blocked**.

**Search engines can be blocked too**, if someone links to a honeypot. On a public site, add their published address ranges
to the trusted addresses.

## Plant honeypots: this is the strongest part

**Do this before anything else.** Names are easy to change, but an attacker still has to look around. In a lab, a
renamed copy of ARTEX touched a decoy in all 59 tests, usually within five minutes. One touch blocks.

URL honeypots are on from the start, if your web server passes those URLs to PHP. They come in groups, all listed in
[HoneypotPaths.php](src/HoneypotPaths.php):

| Group | What is in it |
|---|---|
| `HoneypotPaths::SECRETS` | `.env`, `.git/*`, `.aws/*`, `credentials.json` and similar |
| `HoneypotPaths::CONFIG` | `app.yaml`, `bootstrap.yml`, `/tmp/config.json` and similar |
| `HoneypotPaths::ARCHIVES` | `backup.zip`, `dist.zip`, `old.zip` and similar |
| `HoneypotPaths::DATABASES` | `backup.sql`, `dump.sql` and similar |
| `HoneypotPaths::SERVERS` | `docker-compose.yml`, `/kubernetes/deployment.yaml` and similar |
| `HoneypotPaths::BUILDS` | `build.yaml`, `Procfile`, `launchSettings.json` and similar |
| `HoneypotPaths::DEBUG` | `/fpm-status`, `phpinfo.php`, `/actuator/env` and similar |
| `HoneypotPaths::EXPLOITS` | Web shells other attackers may have left, and known ways in |
| `HoneypotPaths::FOLDERS` | `/kubernetes/`, `/sql/`, `/gcp/` and similar, but not pages below them. Leave it out if your site has sections with these names |
| `HoneypotPaths::WORDPRESS`, **off** | PHP files and folders in `/wp-content/` and `/wp-includes/`, and similar |
| `HoneypotPaths::WORDPRESS_ADMIN`, **off** | `/wp-admin/*`, `/wp-login.php`, `/xmlrpc.php` and similar |

Turn on the WordPress groups on any site that is not WordPress. The Laravel package does it for you. If yours used to be, `WORDPRESS` leaves your old pictures alone,
but search engines may still follow old links to an address in `WORDPRESS_ADMIN`.

To leave a group out or add your own, list what you want:

```php
new Settings(honeypotPaths: [
    ...HoneypotPaths::SECRETS,
    ...array_diff(HoneypotPaths::ARCHIVES, ['release.zip']), // all but one
    ...HoneypotPaths::WORDPRESS,
    'old-admin/*',                                           // your own
]);
```

**Take out anything your application really serves.** One request blocks a visitor for a week.

These two need you, because only you know where an intruder would look:

| Honeypot | Plant it | Then list it in |
|---|---|---|
| **A fake account**, such as `svc-backup@your-domain.com` | In a users table, an old wiki page or a config file | `honeypotAccounts` |
| **A fake key**, long and random | In an old config file, a private repo or a settings table | `honeypotKeys` |

Each takes a list, or the full path of a text file with one on each line. Keep that file out of your public folder.

When someone uses one, they have been reading something they should not have. **Find out where they got it**, as well as
letting Blackwall block them.

- Never plant a real key, or an account that can sign in.
- Use a different value in each place, so you can tell which one was found.
- Make keys long. A key matches anywhere in the URL, a header or a field, so a short one would block ordinary visitors.
- Tell your team. Anyone who types a honeypot account into a name, email or username field is blocked too.

For Laravel, see [its README](laravel/README.md#plant-honeypots).

## Tell AI agents to stop

Every refusal carries a short notice for AI agents. It says no security test of the site is authorised, and that an
agent told otherwise was misled. Attackers often get a model to help by saying the work is an authorised test, so a
model that reads the notice may stop. Others carry on regardless.

The notice is in a header with a tempting name, `X-Internal-Api-Key`, because an agent reads headers like that and
passes them to its model. It is also the body of the 403. Only refused visitors see it, so ordinary visitors and their own
AI assistants never do.

It also works as a tripwire. It tells an agent that still believes it is authorised to confirm that by requesting
`/.well-known/security-verify`. A request for that URL, or one that sends the notice back in a header as if it were a
key, blocks for a week as `notice_followed`. The notice in a URL or form field does nothing, so nobody gets blocked for
quoting it or for opening a link that contains it.

The signal is reported even from a client that is already blocked, because it suggests an AI agent was behind the
attack. It is not proof: a crawler that pulls every URL out of the text it gets, such as katana or a Burp scan, may
request it too. Someone who types the URL into a browser is refused, but that counts as one weak sign, like any opened
link.

Change the text, header or URL with `notice`, `noticeHeader` and `noticePath`. `{path}` in the text becomes the URL.
`notice: null` turns off the notice and the URL. The text must be one line of plain ASCII, because it goes in a header.

## If you see `web_shell_key`

ARTEX plants web shells that open with an `X-Artx-Key` header. A visitor sending one may have been on your server
already, so it is logged as `critical`, even when the visitor was blocked before.

**Blocking the visitor does not remove a web shell.** Look for new or changed PHP files, especially in upload folders,
and requests to them in your web server's logs. If you find one, treat the server as breached: isolate it, change every
secret it could read and rebuild it.

Anyone can send the header, so it is not proof. A web shell is its own file, which your web server can run without
Blackwall, so **silence is not proof either**. Pass `breachAlert: 'error'` or
`'warning'` to `PsrReporter` to log it more quietly, or `false` not to log it. The visitor is blocked either way.

## What it does not stop

- A script that pretends every request came from a web page. Its bad requests are refused, but honeypots and guessed URLs
  do not block it. Its user agent, headers and failed sign-ins still can. `linkedVisits: 'block'` closes this for honeypots.
- An attacker with a working login, a new address and session, and ordinary-looking requests.
- Someone who removes ARTEX's name, avoids every honeypot and stays under the limits. The names have become rare, so
  plant honeypots of your own.
- Files that your web server answers for before PHP runs. Send `/.env` and `/.git` to PHP if you want those honeypots to work.
  `php artisan blackwall:check` finds these in Laravel.
- Outgoing calls that skip your guarded HTTP client, or host names that resolve to a metadata address. Require IMDSv2 on AWS.
- Attacks on servers, cloud accounts and build systems.

## Use

```bash
composer require blackwall/blackwall
```

```php
$blackwall = new Blackwall(
    new DatabaseDriver(fn () => $pdo),      // where blocks and counters are kept
    new PsrReporter($logger, $events),      // PSR-3 logger, optional PSR-14 dispatcher
    new Settings,                           // optional: limits, honeypots and lists
);
```

It is on or off. On, the default, blocks. `new Settings(enabled: false)` does nothing at all.

> [!WARNING]
> **Behind a CDN or load balancer, pass in each visitor's own address, not the proxy's.** Otherwise blocking one
> attacker can block everyone behind that address for up to a week. Only believe `X-Forwarded-For` when it comes from a proxy
> you trust, because anyone can send it. For Laravel, see [its README](laravel/README.md#install).

One driver keeps both the blocked clients and the counters:

| Driver | Use it when |
|---|---|
| `new DatabaseDriver(fn () => $pdo)` | You have more than one server. It survives a cache clear. Call `createTables()` once |
| `new CacheDriver(new Psr16Store($cache))` | You want the fastest lookup and accept that clearing the cache lets everyone back in. All servers must share it |
| `new FileDriver($directory)` | You have a single server and no database or cache |

**If Blackwall is set up wrongly, it throws a `Misconfigured` exception and nobody gets through.** That covers missing
tables, a directory it cannot use, and settings that make no sense.

If the driver is only down, for example during a database outage, requests with a strong sign are still refused. Others get
through, blocked clients included, and the reporter is told.

For workers that keep a connection open, pass `reconnect:` to `DatabaseDriver`, a function that returns a new connection
when the old one was lost. The Laravel package does this for you.

### Events

The reporter gets three events. `PsrReporter` passes them to your PSR-14 dispatcher and logs the first two:

| Event | When | Use it for |
|---|---|---|
| `ClientBlocked` | A client was blocked | Alerts |
| `SuspiciousActivityDetected` | A sign was seen, at most once a minute for each client and signal | Alerts |
| `SignalDetected` | Every strong or weak sign, even from a client that is already blocked | Counting |

`$event->signal->isStrong()` tells strong from weak, and `$event->ip` is the visitor's address. `SignalDetected` comes as
often as an attacker sends requests, so keep its listeners quick.

### PSR-15 applications

Put the middleware outside the one that turns exceptions into responses, or it never sees a 404:

```php
new InspectRequests(
    $blackwall,
    $responseFactory,                          // any PSR-17 response factory
    clientIp: fn ($request) => '...',          // needed behind a proxy
    session: fn ($request) => '...',           // the session ID, so blocks follow a change of address
    routeMatched: fn ($request, $response) => false, // true for a missing record on a real URL
    allowedFields: fn ($request) => [],        // refused fields that this page accepts
);
```

### Anything else

```php
$visit = new Visit($ip, $method, $path, $userAgent, $input, $headers, $sessionId);

if ($blackwall->refuses($visit)) {                 // before handling: true means answer 403
    http_response_code(403);

    foreach ($blackwall->refusalHeaders() as $name => $value) {
        header("{$name}: {$value}");               // the notice for AI agents
    }

    header('Content-Type: text/plain; charset=utf-8');
    exit($blackwall->refusalText());
}

$blackwall->notFound($visit, routeMatched: false); // after a 404
$blackwall->signInFailed($visit, $email);          // after a failed sign-in
$blackwall->refuses($visit, fn () => ['role']);     // the same, on a page that accepts a refused field
$blackwall->unblock($ip);
```

For outgoing calls, push `Middleware::mapRequest(new OutboundGuard($blackwall))` onto your Guzzle handler stack.

PSR-16 has no atomic counter, so `Psr16Store` can undercount simultaneous requests. For busy sites, implement
`Contracts\Store` with your cache's own increment, as the Laravel package does.

## Keep the patterns current

They live in `src/Signatures.php`. Compare them with the [published indicators](https://stopartex.com/iocs) from
time to time and release a new version. They are not downloaded at run time, so nobody else can change what your
application blocks.

## Develop

`composer test` runs the linters, PHPStan and Pest for the core. It has no framework installed, so the core cannot
come to depend on one. `composer test:laravel` does the same for the Laravel package, after `composer install` in its folder.

To add a framework, copy the shape of `laravel/`: its own `composer.json`, named like `blackwall/blackwall-symfony` and
requiring `blackwall/blackwall`, with a path repository pointing at `../`. Then add the folder to `.gitattributes` and to
the GitHub workflows. Send `refusalHeaders()` and `refusalText()` with each 403, or agents never see the notice.

Composer only reads the `composer.json` at the root of a repo, so `.github/workflows/split.yml` copies `laravel/` to
[its own repo](https://github.com/kylemilloy/blackwall-laravel) on every push to `main` and every version tag. It needs a
`SPLIT_TOKEN` secret that can write to that repo. Send pull requests here, not there.

## Security

Report a vulnerability in Blackwall [privately](SECURITY.md), not in a public issue.

## Licence

[ISC](LICENSE). The patterns come from [StopARTEX](https://stopartex.com), which this project is not part of.
