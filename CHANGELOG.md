# Changelog

## 0.1.1, 31 December 2026

- Honeypot URLs now come in groups, listed in `HoneypotPaths`, and you can choose which to use. `Blackwall::HONEYPOT_PATHS` still
  works and holds every group that is on by default.
- Add two groups for sites that are not WordPress, `WORDPRESS` and `WORDPRESS_ADMIN`. They are on in Laravel and off in the core. If you published
  the whole Laravel config, copy the new `honeypot.paths` into yours to get them.
- Block requests for hundreds more URLs that only scanners ask for, such as `/dist.zip`, `/service_account.json`, `/build.yaml` and
  `/kubernetes/`. If your application serves one of them itself, take it off your list before you update.
- Laravel: `blackwall:check` sends ten requests at a time and lists only the URLs with a problem.
- Laravel: fix `blackwall:hits` failing on MySQL.

## 0.1.0, 31 December 2026

- First public version, with a plain PHP core and a Laravel package.
- Add the `SignalDetected` event, sent for every strong or weak sign.
- Laravel: count signals by address and day, in the `SignalHit` model and the `blackwall:hits` command.
- Fix visitors with an empty session ID sharing one block.
- Fix refused fields missed by the PSR-15 middleware, inside objects and in JSON bodies that can be read only once.
- Fix an IPv6 zone, as in `fd00:ec2::254%eth0`, getting past the refused hosts.
- Refuse outgoing requests to a host that is not a well-formed name or address.
