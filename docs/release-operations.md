---
title: Release operations
sidebar_position: 61
description: Build, verify, publish, resync, and roll back OMG releases
---

# Release operations

> **Who this page is for:** OMG maintainers and contributors. It documents publishing a release.
> It is not an everyday user guide. If you are new to OMG, start with
> [Getting started](./getting-started.md).

How releases are built, published, verified, and rolled back.

## Authorize a new release

Main pushes run CI but do not tag or publish. When a release is approved,
confirm the candidate is the current `main` commit and that its push-triggered
CI, Benchmark, Security Audit, Secret Scanning, CodeQL, Coverage, and Docker E2E
have passed. A maintainer with repository write access can run
**Authorize Release** on `main` and fill in
`release-candidate` with `vVERSION@FULL_COMMIT_SHA` (the Cargo.toml version,
prefixed with `v`, and the full SHA of that exact commit). The default
validates the seven existing push results. Select `publish` to create the tag
and dispatch **Release**.

For a fresh CI run before tagging, dispatch **CI** on `main` with the same
`release-candidate` and select `run-qemu` if staged guest verification is
requested. Leave the candidate blank to dispatch CI without authorizing a release.

The tag job runs only on the dispatch's first attempt. It refuses a mismatched
candidate and requires successful push checks for that exact SHA. It checks
the live `main` ref immediately before creating the tag and again before
dispatching **Release** on that tag. If `main` moves after the tag is pushed,
the tag stays immutable and Release is not dispatched.

Advisory import and freshness are verified separately by the advisory service.
OMG enforces its advisory policy during package and runtime operations.

For a publishing dispatch, keep `main` frozen until **Authorize release candidate**
finishes. The live-ref checks and writes are separate operations. Keep pre-interlock
push runs out of the retry queue. A failed dispatch requires fresh approval and a
new dispatch. If it already pushed a tag, leave the tag in place and make a
separate recovery decision before retrying publication.

## Pipeline overview

The release workflow builds and verifies the platform archives, publishes them on GitHub, then syncs them to R2. The version marker moves only after the uploaded objects have passed round-trip verification. Use the workflow for the accepted events, prerequisite checks and recovery path, and the collector for the archive, checksum and SBOM allowlist. [Release workflow](../.github/workflows/release.yml) · [Artifact collector](../scripts/collect-release-artifacts.sh)

Pinned `cargo-cyclonedx` generates a CycloneDX 1.5 dependency SBOM from all Cargo features and targets. GitHub Releases publishes the SBOM and attests it alongside the archives. R2 publishes the archives and checksum sidecars. Each archive contains a platform build, and the dependency SBOM describes the combined Cargo dependency graph. [Snyk Enterprise accepts CycloneDX 1.5 for Cargo dependency scans](https://docs.snyk.io/developer-tools/snyk-cli/commands/sbom-test).

GitHub Actions attestations do not by themselves establish SLSA Levels 1–3 or hardened-builder compliance. The separate `omg audit slsa` implementation does not verify these in-toto build attestations. Use the release-specific `gh attestation verify` checks instead.

## Recovering an R2 sync

If GitHub publication succeeds but `sync-r2` does not, dispatch the `Release`
workflow from `main` with `sync_existing_tag` set to the published tag and
`dry_run` set to `false`. The default dry run does not sync or publish. This
path does not rebuild or edit the release. It downloads exactly six archives
and six checksum sidecars, verifies every checksum and GitHub attestation
against the tag's commit, then runs the normal production R2 upload,
round-trip verification, and latest-marker sequence.

## Client-side verification chain

Clients never trust the release bucket alone:

| Layer | Installer (`install.sh`) | `omg self-update` |
|---|---|---|
| TLS | HTTPS-only pinned hosts (`releases.omg.latham.cloud`) | HTTPS + redacted error URLs |
| Latest resolution | R2 `latest-version` marker only: bounded bare-SemVer text, fail-closed; exact `OMG_VERSION` installs use the given tag verbatim | R2 `latest-version` marker only (R2-only, fail-closed) |
| Checksum | mandatory `.sha256` sidecar | pinned digest verified before extraction |
| Downgrade protection | installs only the resolved latest or the exact requested version | refuses older versions without `--force` |
| Build provenance | `gh attestation verify`; missing `gh` causes refusal, with no supported installer opt-out | `gh attestation verify`; missing `gh` causes refusal unless `OMG_SELF_UPDATE_ALLOW_UNVERIFIED_PROVENANCE=1` explicitly opts out |
| Size bounds | curl + disk constraints | 256 MiB streaming cap, 16 MiB prealloc cap |

The provenance layer exists precisely because a compromise of the R2
credentials could rewrite binaries **and** checksum sidecars together;
GitHub attestations are verified outside the bucket against the selected source
and workflow identity. This retains trust in GitHub, the repository, the release
workflow, and its build environment; it does not eliminate supply-chain risk.

Both clients download archives and sidecars from the R2 release domain
(`https://releases.omg.latham.cloud`). GitHub Releases remains the documented
mirror of the same immutable objects, and the installer pins each archive to
the version it already resolved. The installer resolves "latest" from the R2
marker only. Repointing the marker changes version selection, not the client's
downgrade policy.

## Rollback

`latest-version` is the version-selection pointer; release operations
must treat version-addressed archives as immutable. The release job also
refreshes the mutable bucket copy of `install.sh` and its checksum sidecar.
To select a previously
published version for new downloads:

```bash
export CLOUDFLARE_API_TOKEN=... CLOUDFLARE_ACCOUNT_ID=...
./scripts/r2-rollback.sh 0.1.214           # verify + re-point marker
./scripts/r2-rollback.sh 0.1.214 --dry-run # preview only
```

The script refuses to move the marker to a version whose archives are not
fully present in R2 (all six archives). Fresh installations use the selected
version. Installed clients resolve the same marker, but a normal `omg self-update`
refuses a version older than the installed binary. Users must run
`omg self-update --force` to accept that downgrade. Checksum and provenance
verification still apply. The script does not modify installed binaries.

**To withdraw (rather than roll back) a version with a bad or malicious
binary:** delete its objects from the R2 `omg-releases/` prefix and from
GitHub Releases, rotate credentials if compromise is suspected, then publish
a fixed version and cut a security advisory (see SECURITY.md).

## Credential rotation

Rotate **immediately and unconditionally** if any of the following trigger:

- `CLOUDFLARE_API_TOKEN` appears in a log, PR, or a gitleaks/trufflehog alert
- A release job fails round-trip verification without an obvious cause
- Any unexpected commit to `.github/workflows/` on `main`
- A maintainer account shows unrecognized sessions

Rotation procedure:

1. Create a fresh token scoped to **only** the `omg-releases` R2 bucket (object read/write, no account-level roles).
2. Update the `CLOUDFLARE_API_TOKEN` secret in the `production` environment (release.yml).
3. Delete the old token in the Cloudflare dashboard; verify the new token fails with the old value.
4. Review the Cloudflare audit log for the window since the last known-good release.

## Known platform gaps (documented, not hidden)

- **Windows native:** there is no `windows` cargo feature or backend. Windows
  users are supported through WSL only. A native
  port requires a new package-manager feature and should add a
  `build-windows` CI leg at the same time the feature lands.
- **Linux aarch64:** no release artifact exists; `self_update` fails with an
  explicit error directing users to the manual path rather than
  installing a wrong-arch binary.

## Where to go next

- [Release readiness](./release-readiness.md) lists checks before a tag.
- [QA issue loop](./qa-loop.md) explains smoke and guest failure reporting.
- [Troubleshooting](./troubleshooting.md) covers failed installs and updates.
