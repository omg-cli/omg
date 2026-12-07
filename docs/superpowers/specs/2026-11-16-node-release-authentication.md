# Authenticate Node release manifests before candidate execution

Authenticating a runtime publisher verifies release provenance; it does not establish that signed code has no vulnerabilities.

## Trust policy

- Accept cleartext-signed Node manifests (some releases lack detached sidecars) against separately pinned publisher keys.
- Adding or retiring a signer requires human review. Refuse old releases signed by expired/revoked keys rather than weakening cryptographic policy.
- Activating an already installed runtime does not reauthenticate provenance.

## Owning implementations and tests

- [src/runtimes/node.rs](../../../src/runtimes/node.rs) · [src/core/security/pgp.rs](../../../src/core/security/pgp.rs) · [src/runtimes/keys/README.md](../../../src/runtimes/keys/README.md) · [tests/fixtures/node-release-authentication/provenance.json](../../../tests/fixtures/node-release-authentication/provenance.json)
- Archived [implementation plan](https://github.com/omg-cli/omg/blob/64bbe7a97f80e47b2b5bf47daa3ef6cdcb1ae404/docs/superpowers/plans/2026-11-16-node-release-authentication.md) and [execution ledger](https://github.com/omg-cli/omg/blob/62b728c00cf3124ab7f2c57f1795183285c3d0ad/docs/superpowers/plans/2026-11-16-node-release-authentication-ledger.md)
