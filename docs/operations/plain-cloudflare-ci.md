# Plain Cloudflare runtime pilot

## Build on GitHub, verify runtime on Cloudflare

GitHub builds the release image and runs the Ubuntu recipe offline. The optional Cloudflare pilot runs the same binaries, named tests, native package inventory and daemon checks. The workflow selects development-branch pushes or manual dispatches and admits the returned receipt against the source, image and manifest. GitHub CI, native hosts and QEMU retain their separate acceptance checks. [Workflow](../../.github/workflows/cloudflare-native-ci.yml) · [Runtime checks](../../services/ci/run.py) · [Receipt verifier](../../services/ci/courier.py)

## Retired automation

On November 10, 2026, the retirement check recorded disabled workflows, public and preview endpoints, and empty cron schedules for the old automation. Three inactive container applications were removed. R2 and Durable Object data were retained. These are observations from that check. The October archive preserves the earlier operator guide, CodeLoud handoff, adaptation research and activation questions. [Retirement record](https://github.com/omg-cli/omg/blob/b30fea266fb21df51f671892000a1b19e37039f3/docs/operations/plain-cloudflare-ci.md#retired-automation) · [October archive](https://github.com/omg-cli/omg/tree/ce6ad19d0d99348099642b92522f4b07e86d15f4/docs/operations)

## Observed evidence and limits

Cloudflare compilation on standard-4 did not finish both release binaries within 1,200 seconds. GitHub therefore built the image for the runtime pilot. On its first successful run, the full job took 19 minutes 16 seconds and the hosted runtime step took 32 seconds. The Ubuntu 24.04 amd64 candidate matched 94 explicitly installed packages and 88,451 daemon catalogue entries. Cleanup and instance inactivity were confirmed. Neither sample measures a QEMU speedup or establishes guest boot, kernel, block-device or other-distribution behavior. [Compilation timeout](../benchmarks/cloudflare-release-build-limit-2026-11-10.json) · [Runtime receipt](../benchmarks/cloudflare-runtime-pilot-2026-11-10.json) · [Permission canary](../benchmarks/cloudflare-native-api-canary-2026-11-10.json)

A warm compiler-cache job took 21 minutes 32 seconds. The November report recorded a separate post-merge job at 17 minutes 23 seconds, with 6,778 hits, 18 misses, zero storage read/write errors and three assembler cache errors. A local-disk rehearsal reproduced that error class without R2. [Warm job receipt](../benchmarks/github-portable-r2-warm-2026-11-10.json) · [Post-merge job](https://github.com/omg-cli/omg/actions/runs/42910260081/job/130158902263) · [Original measurements and rehearsal](https://github.com/omg-cli/omg/blob/b30fea266fb21df51f671892000a1b19e37039f3/docs/operations/plain-cloudflare-ci.md#observed-evidence-and-limits)
