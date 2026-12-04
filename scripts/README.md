# Development scripts

Utility scripts for development, testing, and CI of the OMG project.

## Quick Reference

| Script | Purpose | Usage |
| -------- | --------- | ------- |
| `check-perf-regression.py` | Verify no performance regressions | `python3 scripts/check-perf-regression.py` |
| `check-docs-alignment.py` | Fail when docs name a command or option the parser does not have | `python3 scripts/check-docs-alignment.py .` |
| `generate-benchmark-chart.py` | Create benchmark visualizations | `python3 scripts/generate-benchmark-chart.py` |
| `extract-release-notes.sh` | Extract release notes for GitHub releases | `./scripts/extract-release-notes.sh <version>` |
| `collect-release-artifacts.sh` | Stage release artifacts for publishing | `./scripts/collect-release-artifacts.sh <version> <artifact-dir> <release-dir>` |
| `debian-smoke-test.sh` | Debian smoke test in a container | `./scripts/debian-smoke-test.sh` |
| `gen-release-notes.sh` | Generate release notes for a version | `./scripts/gen-release-notes.sh <version>` |
| `r2-rollback.sh` | Roll back R2 release artifacts | `./scripts/r2-rollback.sh` |
| `record-benchmark-run.py` | Archive a hyperfine run into `benchmarks/records/` | `python3 scripts/record-benchmark-run.py` |
| `release-smoke.sh` | Smoke-test published or staged archives in distro containers or a native macOS runner | `./scripts/release-smoke.sh --release latest --distro all` |
| `debt-ratchet.py` | Fail when per-file debt counts exceed the shrink-only baseline | `python3 scripts/debt-ratchet.py` |

## Debt checks

Run `make debt-check` to check the per-file baselines for debt markers and unused-code allowances. After removing debt, run `make debt-refresh` and review the decreased counts.

The [ratchet](./debt-ratchet.py) defines which occurrences count. The [inventory tests](./test_debt_inventory_spans.py) give executable examples of the path metadata exemption and its limits.

## Benchmark verification

Run the [regression checker](./check-perf-regression.py) from the repository root after collecting a search benchmark. Set `OMG_PERF_REQUIRE_BASELINE=1` to require the baseline locally, as the [benchmark workflow](../.github/workflows/benchmark.yml) does. The [gate tests](./test_check_perf_regression.py) exercise the timing thresholds, control measurements and fallback behavior.

## Documentation checks

Run `make audit-docs` to check links, settings, CLI examples and environment-variable names. The [alignment checker](./check-docs-alignment.py) and its [fixture tests](./test_docs_alignment.py) cover command and variable references. A matching variable name establishes a source reference only. Verify its behavior before documenting a guarantee.

## Benchmark charts

The [chart generator](./generate-benchmark-chart.py) plots historical values embedded in the script. For measured runs, use the [benchmark records](../benchmarks/records/INDEX.md).

## Release notes

Use the [extractor](./extract-release-notes.sh) for a single changelog section. For the complete draft, run `./scripts/gen-release-notes.sh 0.1.204 > release-notes.md` with the intended version. This is the [release workflow’s](../.github/workflows/release.yml) notes generator.

## release-smoke.sh

To check staged Linux artifacts before publication, pass the tag represented by the staging directory:

```bash
./scripts/release-smoke.sh --release v0.1.223 --staged-dir ./dist --distro all
```

For published releases, ABI selection, case filters and evidence locations, run `./scripts/release-smoke.sh --help`. Native macOS probes change Homebrew state. Use a disposable runner and supply an independently obtained digest pin. The [case inventory](../tests/cli_behavior_inventory.tsv) defines the contracts, and the [coordinator fixtures](./test-release-smoke.sh) exercise failure reporting and cleanup.

### Optional Sentry reporting

`report-smoke-sentry.sh` runs after the coordinator has collected results and each
case has completed cleanup. It reads `~/.config/omg-smoke/sentry.json`, the path
in `OMG_SMOKE_SENTRY_CONFIG`, or `OMG_SMOKE_SENTRY_DSN` when no file is configured.
A configuration file takes precedence over the environment value. The DSN is
not written to the log. Missing configuration disables reporting.
Reporting requires `jq` and `curl`; failures do not change the original test exit status.

Keep the configuration outside the repository with permissions `600`. Its JSON
object contains a `dsn` string for a hosted Sentry project. Do not put API tokens,
passwords, or a production environment dump in this file.

The reporter sends one failure-summary event per invocation containing only case
IDs, distribution names, result categories, exit codes, elapsed seconds, release,
and run ID. It does not upload stdout, stderr, guest disks, serial logs, credentials,
or arbitrary input fields. `PRODUCT_FAIL`, `HARNESS_ERROR`, and inventory `FAIL`
rows are sent. Other verdicts are not sent as errors. QEMU combines validated
inventory observations with the final lifecycle result in `sentry-results.json`.
Authoritative result files remain unchanged. Full diagnostics stay local.

Input files are limited to 1 MiB. Sanitized failure metadata is limited to
250,000 characters. Oversized reports fail explicitly rather than dropping rows.
Only `release-smoke` and `qemu-matrix` are accepted environment labels.

Transport is bounded to eight seconds, and the coordinator allows at most twelve
seconds for reporting, followed by a two-second kill grace. It does not retry automatically. `reporting.log` records
acceptance or failure without the DSN. HTTP acceptance is not proof that an event
is visible in the project UI. The log records the attempted event ID before
sending. Fingerprints include the release and sorted failure identities, so a
changed failure set can create another issue. This follows Sentry's documented
[grouping by fingerprint](https://docs.sentry.io/platforms/javascript/guides/node/enriching-events/fingerprinting/).
Replay a saved failure report explicitly with:

```bash
OMG_SMOKE_RELEASE=v0.1.223 ./scripts/report-smoke-sentry.sh /path/to/run/results.json
```

Run the network-free coordinator fixtures with:

```bash
./scripts/test-release-smoke.sh
```

The fixture suite checks usage errors, missing and mismatched sidecars,
cleanup after semantic failure, secret redaction, and the result schema. It
uses a controlled fake engine and does not pull images or mutate packages.

**Image provenance:** the digest pins for Arch (`archlinux`), Debian
(`debian:bookworm`), and Fedora (`fedora`) mirror the build container images in
`.github/workflows/release.yml` (`build-arch`, `build-debian`, `build-fedora`).
The Ubuntu pin (`ubuntu:24.04`) mirrors `Dockerfile.ubuntu`.

**Used in:** `.github/workflows/release-smoke.yml`. The workflow remains in
shadow mode and uploads per-case evidence even on failure.

---

## benchmark-qemu.sh

Run `./scripts/benchmark-qemu.sh --print-pins` to list the pinned images by distro and architecture. For setup, image provenance and the Fedora SQLite bundle, see the [local QA guide](../docs/qemu-local.md). Use `--help` for the current runner options.

```bash
./scripts/benchmark-qemu.sh --distro all --fedora-sqlite-bundle /path/to/verified-sqlite --staged-dir /path/to/artifacts --benchmark
```

Read the suite’s `results.json` before qualifying an artifact. Interrupted or unstarted guests leave coverage open. Use warm-cache results for comparisons only when the measured workloads match. For transaction work, start with `--benchmark-transactions 1` to validate the runner before budgeting repeated guest boots. Run the transaction driver inside its controller.

The [coordinator tests](./test-release-smoke.sh) exercise target selection and interruption with a fake engine. Guest execution requires a separate run.

## Release artifacts

Stage the build outputs with the [release collector](./collect-release-artifacts.sh). It defines the archive filenames, checksum sidecars and CycloneDX inventory required by the [publication workflow](../.github/workflows/release.yml). The [collection tests](./test_release_collection.py) exercise complete and invalid bundles. For host and APT ABI selection, see the [installer](../install.sh).

## Script Conventions

- **Shell scripts:** shebang `#!/usr/bin/env bash`, `set -euo pipefail`, marked `+x`
- **Python scripts:** shebang `#!/usr/bin/env python3`, Python 3.8+
- **Exit codes:** `0` success, `1` general failure, `2` invalid usage, `3` missing dependencies, `4` configuration error. Two scripts predate the convention and keep their codes: `r2-rollback.sh` exits `65` (invalid semver) and `66` (missing R2 object); `debian-smoke-test.sh` exits `127` (no container engine).

---

## Contributing

1. Create the script with a proper shebang.
2. Add usage documentation in docstrings/comments.
3. Make it executable: `chmod +x scripts/your-script.sh`.
4. Add an entry to this README.
5. Test locally before committing.

## Related Documentation

- **[Makefile](../Makefile)** - Common development commands
- **[CONTRIBUTING.md](../CONTRIBUTING.md)** - Contribution guidelines
- **[.github/workflows/](../.github/workflows/)** - CI/CD pipelines
