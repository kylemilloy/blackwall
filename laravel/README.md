# Blackwall for Laravel

Laravel wrapper for [`blackwall/blackwall`](https://github.com/kylemilloy/blackwall), which spots AI-driven attackers such
as ARTEX, refuses the request and keeps them out. It also records which addresses set off each signal, and how often.
The core's README explains what counts as a sign and what it does not stop.

Works with Laravel 12.22 or later and 13, on PHP 8.4 or later.

## Install

Until both packages are on Packagist, point Composer at GitHub:

```bash
composer config repositories.blackwall vcs https://github.com/kylemilloy/blackwall
composer config repositories.blackwall-laravel vcs https://github.com/kylemilloy/blackwall-laravel
composer require blackwall/blackwall:dev-main blackwall/blackwall-laravel:dev-main
```

Or at a copy on your own machine, to try changes at once:

```bash
composer config repositories.blackwall path ../blackwall
composer config repositories.blackwall-laravel path ../blackwall/laravel
composer require blackwall/blackwall:@dev blackwall/blackwall-laravel:@dev
```

Then:

```bash
php artisan vendor:publish --tag=blackwall-config
php artisan migrate
```

That is all the wiring, and it blocks from the start. The package checks every request before your routes run,
listens for failed sign-ins and checks calls made with Laravel's HTTP client.

> [!WARNING]
> ## Set up trusted proxies first, or you can block everyone
>
> Behind a CDN, load balancer or reverse proxy that Laravel does not trust, **every visitor appears to have the
> proxy's address**. If that address is public, blocking one attacker blocks **everyone behind it, for up to a week**. If it
> is private, no address is ever blocked, only sessions and tokens.
>
> List your proxies in `bootstrap/app.php`:
>
> ```php
> ->withMiddleware(function (Middleware $middleware): void {
>     $middleware->trustProxies(at: ['10.0.0.0/8']); // your load balancer's addresses
> })
> ```
>
> - **List every proxy in the chain.** With a CDN in front of a load balancer, include the CDN's published ranges too.
> - **Use `at: '*'` only when there is one proxy and nobody can reach your servers around it.** Otherwise attackers
>   can fake their address.
> - **Check it:** `request()->ip()` must return your own public address when you visit the live site.

Blackwall logs an error, at most once a day, when a request arrives through a proxy Laravel does not trust. It cannot
tell when you trust the load balancer but forgot the CDN, so do the check above as well. If you have no proxy, a
visitor faked the header and you can ignore the error.

## Plant honeypots

**This is the strongest part of Blackwall, and it needs you.** Put a fake account and a fake key where only an intruder
would find them, then list them in two text files, one on each line, and give their full paths in `.env`:

```dotenv
BLACKWALL_HONEYPOT_ACCOUNTS=/var/www/shared/honeypot-accounts.txt
BLACKWALL_HONEYPOT_KEYS=/var/www/shared/honeypot-keys.txt
```

Keep the files out of `public/` and out of git. You can also put a list straight into `config/blackwall.php`.

Anyone who uses one is blocked at once. [Where to plant them, and what to avoid](https://github.com/kylemilloy/blackwall/blob/main/README.md#plant-honeypots-this-is-the-strongest-part).

To also block visitors that another site or an opened link sent to a honeypot, set `linked_visits` to `block` in
`config/blackwall.php`. Any site could then get your visitors blocked, for example with an image that points at your `/.env`.

URL honeypots such as `/.env` are on by default, but nginx often answers those itself, and then they cannot work. Laravel's
sample nginx config does this for `/.env` and `/.git`. **Check yours after every deploy or server change:**

```bash
php artisan blackwall:check https://example.com
```

It requests every honeypot URL, and fails if one is answered before Blackwall sees it. It also shows the address Blackwall
sees for you, and warns when a file such as `/.env` may be public.

A check from inside your network can miss the CDN or load balancer. To check from outside, make a token on the server
and use it in a copy of the application on your own machine:

```bash
# On the server. The token works for 60 minutes
php artisan blackwall:token --ttl=60

# On your machine
php artisan blackwall:check https://example.com --token=1a2b-3c4d-...
```

The token only makes Blackwall report what it would do. Those requests never reach your application, so the token does
not let anyone in, but it does show which URLs are honeypots. The list of URLs comes from the machine running the check, so
use the same `config/blackwall.php`.

## See who is trying

Every strong or weak signal is counted by address and day, including those from visitors who are already blocked:

```bash
php artisan blackwall:hits
php artisan blackwall:hits --days=7 --ip=203.0.113.7
```

For a dashboard or a report, use the model. Each row is one address, one signal and one day:

```php
use Blackwall\Blackwall\Laravel\Models\SignalHit;

SignalHit::query()
    ->where('strength', 'strong')             // or 'weak'
    ->where('day', '>=', today()->subWeek()->toDateString())
    ->selectRaw('ip, sum(hits) as hits')
    ->groupBy('ip')
    ->orderByDesc('hits')
    ->get();
```

- An IPv6 visitor is counted by its /64, which is also what gets blocked.
- An address in the list is not proof. Another site can make an innocent visitor's browser request your `/.env`.
- Recording needs a database. It is on with the `database` driver. With `cache` or `file`, set `BLACKWALL_RECORDING=true`
  and migrate.
- **Addresses are personal data in many countries.** Rows are deleted after 90 days. Change that in `recording.keep_days`,
  and mention it in your privacy notice if you need one.

## Listen for events

| Event, in `Blackwall\Blackwall\Events` | When | Use it for |
|---|---|---|
| `ClientBlocked` | A visitor was blocked | Alerts, or disabling an account |
| `SuspiciousActivityDetected` | A signal was seen, at most once a minute for each visitor and signal | Alerts |
| `SignalDetected` | Every strong or weak signal | Your own counting |

```php
use Blackwall\Blackwall\Events\SignalDetected;

Event::listen(function (SignalDetected $event): void {
    $event->signal->value;       // "honeypot"
    $event->signal->isStrong();  // true
    $event->ip;                  // "203.0.113.7"
    $event->context;             // method, path, user_agent and details of the signal
    $event->alreadyBlocked;      // true when an earlier signal had already blocked this visitor
});
```

`SignalDetected` comes as often as an attacker sends requests, and before the response, so queue anything slow.

## Configure

Everything has a default. You may want to:

- Add offices, integrations and booked penetration tests to `BLACKWALL_TRUSTED_IPS`.
- Add payment webhooks to `trusted_paths` in `config/blackwall.php`. `webhook/*` covers everything under `webhook/`.
- Change how long each kind of block lasts, in `block_for`.
- Change the [notice for AI agents](https://github.com/kylemilloy/blackwall/blob/main/README.md#tell-ai-agents-to-stop) in `notice`, or set it to `false` to turn it
  off. Keys you leave out keep their default. It is the message of the 403, so your own 403 page shows it if it shows
  the message, as Laravel's does.
- List the hosts your application calls in `outgoing_requests.allowed_hosts`. **Every other host is then refused.** Until
  you do, only known bad hosts are, and each other host is logged once a day at `info` level to help you build the list.
  This covers Laravel's HTTP client, not SDKs that bring their own.

One driver keeps both the blocked clients and the counters. Each has its own settings under `drivers`:

| `BLACKWALL_DRIVER` | Use it when |
|---|---|
| `database` | The default. Shared by all servers and survives a cache clear. Run `php artisan migrate` first |
| `cache` | You want the fastest lookup and accept that clearing the store lets everyone back in |
| `file` | You have a single server and no database or cache. Add `storage/framework/blackwall` to `.gitignore` |

> [!WARNING]
> **If Blackwall is set up wrongly, every page returns a 500 and nobody gets through.** That covers an unknown driver, a
> migration that has not run, a directory it cannot use, and settings that make no sense. **Run the migration before
> the new code goes live.**

During an outage, such as the database being down, requests with a strong sign are still refused. Others get through,
blocked clients included, and the error is reported.

With the `file` driver, run artisan commands as the web server's user, for example `sudo -u www-data php artisan
blackwall:check`. Otherwise the web server may not be able to use the files they create.

| Variable | Default | |
|---|---|---|
| `BLACKWALL_ENABLED` | `true` | `false` or `0` turns everything off. Anything else leaves it on |
| `BLACKWALL_DRIVER` | `database` | `database`, `cache` or `file` |
| `BLACKWALL_DB_CONNECTION` | default connection | For the `database` driver |
| `BLACKWALL_TRUSTED_IPS` | | Addresses or CIDR ranges, separated by commas |
| `BLACKWALL_HONEYPOT_ACCOUNTS` | | Full path of a text file, one on each line |
| `BLACKWALL_HONEYPOT_KEYS` | | The same |
| `BLACKWALL_CACHE_STORE` | default store | For the `cache` driver. All servers must share it |
| `BLACKWALL_RECORDING` | on with the `database` driver | `true` or `false`, to count signals whichever driver you use |
| `BLACKWALL_LOG_CHANNEL` | default channel | |
| `BLACKWALL_BREACH_ALERT` | `true` | How loudly to log a [possible breach](https://github.com/kylemilloy/blackwall/blob/main/README.md#if-you-see-web_shell_key): `true` or `critical`, `error` or `warning`. `false` does not log it. It blocks either way |

Limits and lists are in `config/blackwall.php`.

## Use

Fields in `refused_fields`, such as `is_admin`, are refused on every route. Add your own, such as `role`, then allow them
on the routes that need them:

```php
Route::put('/admin/users/{user}', UpdateUserController::class)->middleware('blackwall.allowed_fields:role,permissions');
```

It works on a route or a route group, but not in a controller. **It does not check who the visitor is**, so protect the
route with your usual authorization too.

See who is blocked, and let someone back in:

```bash
php artisan blackwall:list
php artisan blackwall:unblock 203.0.113.7
```

Unblocking an address also unblocks any session or token blocked by the same request. The `cache` driver cannot do that.

## Develop

This package lives in the [`laravel/` folder of the main repo](https://github.com/kylemilloy/blackwall/tree/main/laravel).
Its own repo is a copy, so send pull requests to the main one. There, `composer test` runs the linters, PHPStan and Pest.
It uses the core from the folder above, so changes there show up at once.
