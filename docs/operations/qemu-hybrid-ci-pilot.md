# Hybrid CI and QEMU performance pilot

The November pilot measured guest scheduling and image transfer separately.
In the main CI workflow, dispatch with `run-qemu` to select the guest checks.
When x86 artifact reuse is selected, each distro has a readiness job. The guest
verifies its release pair before use, and Fedora also selects a verified SQLite bundle.
The workflows define which jobs must succeed. [Guest lane](../../.github/workflows/qemu-lane.yml) · [Artifact admission](../../scripts/native-build-artifact.py) · [CI Success](../../.github/workflows/ci.yml)

## Measured baseline

The [#1058 run](https://github.com/omg-cli/omg/actions/runs/44313803542#artifacts)
provides an observational baseline. The first interval includes runner queueing
and is an upper bound on the scheduling savings.

| Distro | Artifact upload to guest start | Guest body | Publisher transfer |
| --- | ---: | ---: | ---: |
| Arch | 10m02s | 7m37s | 4s |
| Debian | 8m04s | 8m58s | 6s |
| Debian Trixie | 12m06s | 10m34s | 5s |
| Ubuntu | 14m40s | 12m22s | 5s |
| Fedora | 14m57s | 12m13s | 12s |

Compare artifact upload, readiness completion, guest start, guest completion
and final required status for each distro. Separate runner wait from execution.
For promotion, run warm and cold repetitions with the same source, image pins
and test identities. Record medians, ranges, all results and hosted runner
minutes. Use enough samples before reporting a tail percentile. Additional
readiness jobs also consume runner slots. [GitHub limits](https://docs.github.com/en/actions/reference/limits)

## Private R2 transfer pilot

I mirrored the Debian Trixie x86_64 image pinned by this branch. The original
341,180,416-byte image is stored as two equal uncompressed parts under its
publisher SHA-512 digest in the private
`omg-qemu-image-pilot-20261118` R2 bucket. A verified lifecycle rule expires
the objects after seven days. The parts fit Wrangler's single-request size
limit. Required CI still uses its existing publisher and cache paths.

On Windows, each trial used fresh files on C:. The publisher path uses curl.
The mirror path uses two parallel authenticated Wrangler 4.163.0 reads and
ordered assembly. Both paths include final verification with
`scripts/verify-qemu-image.py` against the exact manifest pin. Debian's
documented unsigned-publisher checksum policy still applies. Seconds below
are end to end, including verification. Order alternated in each series.

| Series and pair | Publisher | Private R2 |
| --- | ---: | ---: |
| 1 / 1 | timeout | fetch failure |
| 1 / 2 | 6.832 | 16.568 |
| 1 / 3 | 7.397 | 7.365 |
| 2 / 1 | 7.542 | 8.834 |
| 2 / 2 | 6.636 | 6.361 |
| 2 / 3 | timeout | fetch failure |
| Median of four successes | 7.115 | 8.100 |
| Range of four successes | 6.636–7.542 | 6.361–16.568 |

Both paths verified four of six attempts. The mirror demonstrated correct byte
delivery and no speed or reliability win on this host. It remains a canary.
A hosted comparison should use one private digest-keyed S3 object and short
GET-only authorization, repeat against the same publisher pin and runner
region, and report timeout/fallback separately. A CDN test is a separate
comparison. Never admit or boot a partial, stale, or corrupt image.
[Presigned URLs](https://developers.cloudflare.com/r2/api/s3/presigned-urls/)
· [Cacheable size limits](https://developers.cloudflare.com/cache/concepts/default-cache-behavior/#cacheable-size-limits)

## November proposals

1. **Reuse release binaries.** The pilot proposed a one-platform trial.
   The release workflow now defines source-bound archive smoke, packaging,
   provenance and publication. [Release workflow](../../.github/workflows/release.yml)
2. **Reuse setup and compilation.** Compare a pinned controller image and same-ABI nextest archives using the original test identities, serial constraints and rolling-package checks. Include final link time.
3. **Trial Cloudflare compute.** The Ubuntu pilot's hosted body took 32 seconds, while a separate release build exceeded 20 minutes. Compare the full critical path, cleanup, privileges and actual credit consumption. [Runtime pilot](plain-cloudflare-ci.md)
4. **Shard guests before changing the VMM.** In #1058, Fedora inventory rows totalled 281 seconds, including 113 seconds for the Rust install. A shadow trial would use separate writable overlays, identities and resource budgets, and demonstrate each expected case exactly once.
5. **Require guest parity for a VMM replacement.** Fresh boot IDs, device behavior, package transactions and recovery require direct comparison against the existing guest oracles. Retain real ARM and macOS coverage.
6. **Use disposable Windows guests.** The [local QEMU guide](../qemu-local.md) owns WHPX and overlay setup.
7. **Test exact-main delivery during bursts.** Rehearse rapid main pushes, stacked PRs and synthetic merge provenance before changing queue policy.

The [full November pilot](https://github.com/omg-cli/omg/blob/ed25865d54709e47839e1355c5790438145cbac8/docs/operations/qemu-hybrid-ci-pilot.md) preserves the original experiment recipes and provider references. Use end-to-end latency, failures and actual billing to judge a replacement.
