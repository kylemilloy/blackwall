# Changelog

## 0.1.0, 31 December 2026

- First public version, with a plain PHP core and a Laravel package.
- Add the `SignalDetected` event, sent for every strong or weak sign.
- Laravel: count signals by address and day, in the `SignalHit` model and the `blackwall:hits` command.
- Fix visitors with an empty session ID sharing one block.
- Fix refused fields missed by the PSR-15 middleware, inside objects and in JSON bodies that can be read only once.
- Fix an IPv6 zone, as in `fd00:ec2::254%eth0`, getting past the refused hosts.
- Refuse outgoing requests to a host that is not a well-formed name or address.
