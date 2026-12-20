# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately, through GitHub's
[private vulnerability reporting](../../security/advisories/new) for this
repository. Do not open a public issue.

Include what you found, how to reproduce it, and the version of Argus or of
this repository. We acknowledge reports within 5 working days and aim to ship
a fix within 90 days, sooner for anything that exposes user secrets. We credit
reporters who wish to be named once the fix is released.

## Scope

- The vault (`vault/`): key derivation, wrapping, data encryption.
- The team cryptography (`ts/src/teams/`): team key sealing, shared secrets,
  member key verification.
- The scripts run on servers and their parsers (`ts/src/access/`): anything
  that would make a scan write, read more than `PROTOCOL.md` says, or let a
  crafted `authorized_keys` file or path change what a revocation writes.
- Any gap between `PROTOCOL.md` and what the code does.

The limits listed in `PROTOCOL.md` §6 are known and documented; reports that
show a practical attack building on them are still welcome.
