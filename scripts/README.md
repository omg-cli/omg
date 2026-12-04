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

Configure a hosted Sentry project only when you intend to send smoke failure summaries. Keep the DSN configuration outside the checkout with mode `600`. Run `./scripts/report-smoke-sentry.sh --help` for configuration precedence.

Inspect the run’s local evidence before replaying a report. A replay sends a new event. To replay a saved release failure, run:

```bash
OMG_SMOKE_RELEASE=v0.1.223 ./scripts/report-smoke-sentry.sh /path/to/run/results.json
```

The [reporter](./report-smoke-sentry.sh) defines the fields it sends. Its [offline tests](./test_report_smoke_sentry.py) inspect the envelope captured by a fake transport. An HTTP acceptance recorded in `reporting.log` confirms transport acceptance only.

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
