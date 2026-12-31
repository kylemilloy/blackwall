# Security policy

## Report a vulnerability

Please [report it privately on GitHub](https://github.com/kylemilloy/blackwall/security/advisories/new), for the core and
the Laravel package alike. Do not open a public issue.

Say which version you use, what an attacker can do, and how to repeat it. A request that gets past Blackwall is enough
if you do not have a full example.

## What counts

- A way for a blocked client to get back in without changing its address, session and token.
- A way to get an ordinary visitor blocked, beyond the limits the READMEs describe.
- A way past the check on outgoing requests.
- Anything in Blackwall that exposes the application's data, or takes it down.

An attack tool that Blackwall does not recognise is not a vulnerability. Open a normal issue for that, and leave out
anything that could identify a victim.

## Supported versions

Fixes go into the latest release only.
