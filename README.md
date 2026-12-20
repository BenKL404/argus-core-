# Argus core

The open part of Argus, a desktop SSH
client that tells you who can log in to your servers and removes the access
that shouldn't be there.

Argus's central promise, that its server cannot read your secrets, can't be
checked from outside a closed application. This repository makes it
checkable: it holds the code that promise rests on, and the specification.

| | |
|---|---|
| [`PROTOCOL.md`](PROTOCOL.md) | What is encrypted, how, what the server sees, and the known limits |
| [`vault/`](vault) | The vault key model (Rust): data key, Argon2id wrapping, recovery key |
| [`ts/src/teams/`](ts/src/teams) | Team key sharing and member key verification (TypeScript, tweetnacl) |
| [`ts/src/access/`](ts/src/access) | The scripts Argus runs on your servers: read-only scan, key revocation, open sessions |
| [`vectors/`](vectors) | Vault test vectors from an independent implementation |
| [`SECURITY.md`](SECURITY.md) | How to report a vulnerability |

The application around it (interface, SSH engine, server) is not published.

## Tests

```sh
cd vault && cargo test          # vault, against vectors/vault.json
cd ts && npm ci && npm test     # access scripts (run under sh) and team crypto
node vectors/generate.mjs       # regenerate the vectors (Node ≥ 24.7)
```

## License

Apache License 2.0, see [`LICENSE`](LICENSE).
