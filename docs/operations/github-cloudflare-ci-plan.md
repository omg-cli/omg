# GitHub and Cloudflare CI latency

The project’s target is six to seven minutes from a commit or PR update to all required checks passing, including queue time, coverage and native acceptance. GitHub owns merge and release decisions. Cloudflare provides a private compiler cache and a bounded Ubuntu runtime pilot. The coding agent stays local. [Runtime pilot and evidence](plain-cloudflare-ci.md)

The November 2026 research evaluated the Cloudflare CI SDK, ephemeral runners, dependency reuse and image caching. Its workflow inventory, implementation sequence and outstanding work describe the revisions under review. The full decision record preserves the alternatives, primary sources, cost assumptions and per-stage acceptance criteria. [November research and implementation record](https://github.com/omg-cli/omg/blob/eeb785ff5d1de657f0a8f0594f2a841ee81fa4f8/docs/operations/github-cloudflare-ci-plan.md)

## What counts as an improvement

Measure three outcomes separately on the same source revision.

| Outcome | Completion point |
| --- | --- |
| Merge readiness | The last required check has passed, including its selected jobs. Count queue time from the source event. |
| Release eligibility | The exact main commit has the successful prerequisite runs the release workflow admits. |
| Published delivery | Packaging, staged smoke tests, provenance, GitHub publication and the R2 round trip have completed. |

For a cold/warm comparison, establish that the disposable cache prefix is empty, then rerun the same source against that prefix. Record queue, build, test, transfer and cleanup time separately. The promotion criterion is the matched pair followed by at least five successful warm samples and representative Rust, dependency and workflow changes. Report medians, ranges, first-attempt success and failures. Scheduled mutation, fuzzing and release QA keep their own budgets and results.

A proposed replacement must run the same application and guest contracts and produce verifiable receipts for the current source. A container smoke test exercises only its selected behaviors. Retiring a QEMU lane requires equivalent evidence for the affected guest contracts, including boot, package transactions and recovery where applicable. Before promoting paid compute, confirm the account’s Startup award covers actual usage. The November experiment budget was one diagnostic wave, up to two instances and a 15-minute lifetime. The award readback did not establish invoice deductions.

## Where the checks run

| Question | Executable owner |
| --- | --- |
| Which helpers, native jobs and guests must succeed for this source? | [CI workflow and final gate](../../.github/workflows/ci.yml), [QEMU matrix](../../.github/workflows/qemu-matrix.yml) and [per-distro guest lane](../../.github/workflows/qemu-lane.yml) |
| Can this run reuse a compiler input or native release pair? | [R2 cache probe](../../scripts/ci-r2-cache.py) and [native artifact admission](../../scripts/native-build-artifact.py) |
| Which instrumented coverage and benchmark results count? | [Coverage workflow](../../.github/workflows/coverage.yml), [base comparison](../../scripts/require-base-coverage.py) and [benchmark workflow](../../.github/workflows/benchmark.yml) |
| Which build, smoke and publication steps apply to this release? | [Release workflow](../../.github/workflows/release.yml) |
| What was exercised on Cloudflare? | [Runtime pilot workflow](../../.github/workflows/cloudflare-native-ci.yml) and [November pilot receipt](../benchmarks/cloudflare-runtime-pilot-2026-11-10.json) |

## Measured baseline

At main commit `6e37c4b1`, CI Success took **24m08s** from workflow creation, and required coverage took **7m43s**. The six-to-seven-minute merge target was still open at that revision. [CI run](https://github.com/omg-cli/omg/actions/runs/42957876886), [coverage run](https://github.com/omg-cli/omg/actions/runs/42957876615)

The same-source Benchmark workflow fell from **11m50s to 9m11s** on a warm rerun. The first run’s prefix emptiness was unverified. A separate Ubuntu pilot finished the hosted runtime step in **32s** and the whole job in **19m16s**. Compiling both release binaries on a standard-4 Cloudflare instance exceeded **1,200s** in another trial. Those measurements explain the choice to build on GitHub and evaluate bounded runtime work separately. [Benchmark pair](../benchmarks/github-benchmark-r2-2026-11-11.json), [runtime pilot](../benchmarks/cloudflare-runtime-pilot-2026-11-10.json), [compilation trial](../benchmarks/cloudflare-release-build-limit-2026-11-10.json)
