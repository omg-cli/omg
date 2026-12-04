# Authenticate Node release manifests before candidate execution

The user delegated implementation choices to improve OMG's package and runtime security, including reducing exposure to CVEs and zero-days. This change authenticates a runtime publisher; it does not establish that signed code has no vulnerabilities. Runtime advisory matching, fresh feeds and installation isolation remain separate requirements in the advisory coverage design.

## Trust decision and executable checks

Node releases can lack a detached signature. OMG accepts the cleartext-signed manifest and pins the publisher authorities separately from the download. Adding or retiring a signer requires human review. That decision affects which historical releases users can install. [Trust set and refresh procedure](../../../src/runtimes/keys/README.md)

The Node install tests exercise signed-manifest selection and rejection before any archive request. The PGP tests cover signed input bounds, signature validity and signer policy. The interoperability fixture records the upstream bytes used to check the verifier. [Node install tests](../../../src/runtimes/node.rs) · [PGP tests](../../../src/core/security/pgp.rs) · [Fixture provenance](../../../tests/fixtures/node-release-authentication/provenance.json)

Activation of an already installed runtime does not reauthenticate its provenance. Advisory coverage and release acceptance are tracked separately.

## Compatibility and release review

Old releases signed by currently expired/revoked keys may be refused. Report that limitation; do not disable cryptographic policy to accept them. Missing or rotated signer keys must produce a clear error, never a success message. Confirm behavior in `pgp` and no-`pgp` builds. The new trust asset must be included in source packaging and tracked with its refresh instructions.

Verification must include generated good/tampered/foreign/expired/revoked cases, cleartext canonicalization and resource bounds, and a real vendor-signed fixture with pinned provenance. Existing checksum retry/integrity tests must retain their assertions while moving to signed fixtures. A controlled bypass fault must fail the end-to-end rejection test. Native proof, public CI, packaging, and independent security review remain required; a green unit test is not proof of complete supply-chain security.

## Primary references

- https://github.com/nodejs/node#verifying-binaries
- https://github.com/nodejs/node/blob/main/doc/contributing/releases.md
- https://github.com/nodejs/release-keys
- https://github.com/nodejs/node/issues/58249 (release lacking detached sidecar)
