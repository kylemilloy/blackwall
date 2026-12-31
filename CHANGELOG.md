# Changelog

## Unreleased

- First public version, with a plain PHP core and a Laravel package.
- Add the `SignalDetected` event, sent for every strong or weak sign.
- Laravel: count signals by address and day, in the `SignalHit` model and the `blackwall:hits` command.
