# Eclipse Temurin release certificate

`temurin-release-key.asc` contains the public certificate distributed by
[Adoptium's package repository](https://packages.adoptium.net/artifactory/api/gpg/key/public).
Its primary fingerprint is `3B04D753C9050D9A5D343F39843C48A565F8F04B`,
published in [Adoptium's GPG verification guide](https://adoptium.net/installation/gpg-verification).
The certificate was retrieved on 2026-11-30 with SHA-256
`a46d5d3ab75c3c86dddf1bfd2957a067a24b1c6b2d2ed2bc69294bf970c5160b`.

The certificate verified the detached signature of the Linux x64
[JDK 21.0.13.1+2 archive](https://github.com/adoptium/temurin21-binaries/releases/tag/jdk-21.0.13.1%2B2)
whose SHA-256 is `bb8a93f9ae6e7a693b2b721e85dbeff26ae1a77447985a8d7afcdd9c7cf6222e`.
The Adoptium API provides the archive and its detached signature in the same
package record.

OMG uses this certificate for new Java installations. Releases without a
detached signature are unavailable for fresh installation. A key rotation
requires reviewing the publisher's updated fingerprint and certificate, then
verifying a current release before updating OMG's pin.
