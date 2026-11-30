# Advisory assessment pilot implementation plan

The pilot gives operators a version-aware second opinion for public npm and PyPI packages. It keeps the existing name-based endpoints available. The reviewed research report lives in OMG Web at `docs/audits/2026-11-30-omg-advisory-runtime-enterprise.md`.

- [x] Add an opt-in, authenticated batch route to the advisory Worker. Use bounded, read-only queries to the fixed OSV endpoint and say which coordinates are shared upstream.
- [x] Recheck OSV candidates using npm SemVer and PyPI PEP 440. Retain source record IDs, revision dates and hashes of the observed pages. Include explicit partial results for unsupported evidence and incomplete responses.
- [x] Exercise the actual Worker through workerd. Verify exact versions, rate limits, privacy boundaries and the existing v1 routes with the service suite.
- [x] Expose the CVE cursor and completed publisher watermark separately, including the last completed watermark during later catch-up.
- [x] Add optional authenticated Cloudflare Cron refresh for the ten GitHub-backed runtime sources. Verify the JWT, outbound destination and schedule locally.
- [x] Authenticate available Zig and Temurin release archives before extraction. Verify provider-specific key and signature support, and retain exact artifact binding in the install flow.

## Local verification

The advisory service passed 176 tests, including the workerd package endpoint
test and the CVE checkpoint tests. Type checking, scoped anti-slop lint, and
both Wrangler dry runs passed. The repository-wide lint still reports
existing diagnostics in other code.

The Ubuntu 26.04 build with `pgp,license` passed 31 targeted Rust tests and
both isolated HTTPS installer replays. The installer test executable's
SHA-256 was `4e04335b32cfe8771c1c8df2903ba703647941fabe3e0cbfd30a49ae9905c744`.
The existing verifiers independently authenticated the official Zig 0.2.0
and Temurin 21.0.13.1+2 Linux x86-64 archives. The Temurin control also
rejected a signature from a different genuine release. This verification
wave used a PGP-enabled Linux build. The production Worker has yet to
receive the dedicated shadow and scheduled-refresh credentials.

## Public reference sample

On November 30, 2026, the local pilot queried live OSV for 16 versions of eight
public npm and PyPI packages. The local matcher confirmed all IDs OSV returned
in this sample. Two PyPI results remained partial because some source records
also carried ranges the package-version matcher could not evaluate. The two
eight-coordinate batches took 260 ms and 423 ms from this workstation, including
the parallel upstream calls. These are spot measurements against the same
upstream source. A scanner comparison needs a frozen corpus and separate
publisher and distribution evidence. [OSV query contract](https://google.github.io/osv.dev/post-v1-query/)

## Next evidence for native package matching

Start with Debian's source-package identity and Canonical's OSV records, which
preserve release-specific status. For each distro, include a vulnerable build,
the first fixed build, a superseding build and a same-name package with
unverified repository origin. Use the local package manager to compare native
versions. Canonical's ESM records also need an explicit support-entitlement
dimension before an API can say a fix is available to a customer.
[Debian Security Tracker](https://security-team.debian.org/security_tracker.html) · [Canonical OSV](https://documentation.ubuntu.com/security/security-updates/osv/)

For the curl backport control, native `dpkg` confirmed that Debian Bookworm's
`7.88.1-10+deb12u3` sorts below the published fixed `7.88.1-10+deb12u4`, and
Ubuntu Jammy's `7.81.0-1ubuntu1.13` below its fixed `7.81.0-1ubuntu1.14`.
These cases establish version ordering. Future native matching also needs to
establish that each installed or proposed build comes from the declared
distribution repository.
[Debian curl status](https://security-tracker.debian.org/tracker/CVE-2023-38545) · [Ubuntu curl status](https://ubuntu.com/security/CVE-2023-38545)

Rust's stable and exact 1.85.0 channel manifest signature URLs each returned
an 801-byte armored PGP signature in the same research pass. The next
runtime verification change can authenticate the exact channel manifest
before it supplies component URLs and checksums. Check the publisher key and
rotation policy, including archived and nightly releases, before enforcing
the new requirement. [Rust Forge channel layout](https://forge.rust-lang.org/infra/channel-layout.html)

Pilot admission uses the existing release process. Hosted rollout, durable
historical backfills, signed replay, sustained source freshness and a
cross-scanner accuracy benchmark require their own release evidence.
