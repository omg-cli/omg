# OMG Integration Test Suite

The suite mixes production-boundary tests, mock-backend contracts, dependency
characterization tests, and opt-in live-system tests. Passing counts and line
coverage alone do not establish that these tests protect their named behavior.

**Do not run the whole suite against a valuable host.** Some tests bypass the
shared CLI runner, attempt runtime downloads, or call native package tools.
`OMG_TEST_MODE=1` is not a filesystem, network, or privilege sandbox. The
`docker_tests` feature also enables execution flags without proving that the
process is inside a disposable container.

The shared CLI runner isolates HOME, XDG and OMG directories and closes stdin.
`TestProject` preserves its isolated home and package state between calls.
These protections do not apply to direct library calls or independently
constructed processes. Run broad verification in a disposable environment
with no credentials, no host package access, bounded timeouts, and build/test
scratch outside RAM-backed `/tmp`.

## Test-quality audit

The 2026-09-05 audit record is in
[`.audit/deep-audit.tsv`](../.audit/deep-audit.tsv), under `test-audit-*` rows.
It distinguishes experimentally proven false-green tests from open static
review candidates. A `coverage_*.rs` filename is not evidence of a weak test;
many of those files exercise real state transitions, IPC, and error paths.

Four controlled mutations exposed gaps in the old tests: full-secret leakage,
acceptance of altered PGP data, omitted intermediate-certificate expiry checks,
and omitted hostile runtime-pin validation. The strengthened tests reject
those same mutations and pass with unmodified production code.

The audit also replaced crash-string checks with a process-completion oracle,
parsed JSON rather than matching fragments, corrected ambiguous fixtures, and
isolated shell configuration writes. Runtime-detection fixtures now assert an
activation-link transition using seeded installations, not a live download.

Do not interpret the reported pass count as the number of behaviors proven.
Some tests return successfully when prerequisites or opt-in flags are absent.
Remaining work includes these silent skips, production paths replaced by test
replicas, and network dependencies in tests described as hermetic. Broad local
verification covers the Arch feature set; it does not certify every platform,
ignored live-system test, doctest, or fuzz campaign.

## Philosophy

1. **Pin observable behavior**: assertions must be able to fail on a real
   regression; panic-string greps alone are not coverage
2. **Isolate everything**: unique data dirs per invocation; no test may
   mutate process-global state without restoring it
3. **Prove the claimed fault**: establish a passing control, inject one fault,
   and require the expected failure. Repair misleading fixtures or rename
   characterization tests; do not delete tests merely to improve pass counts.
4. **Real-system coverage is opt-in** via the environment flags below

## Running Tests

### Quick Start

In a disposable environment with the selected backend’s build dependencies, run
a specific Cargo test target. For example, to run the Arch version comparison tests:

```bash
cargo test --locked --features arch --test version_tests
```

Use `cargo test --lib` for library tests. Each `--test NAME` selects one
integration target. [Cargo.toml](../Cargo.toml) defines the backend features.

### Environment Variables

Tests use environment variables to control behavior:

```bash
# Enable tests that require real system access (pacman, ALPM)
export OMG_RUN_SYSTEM_TESTS=1

# Enable tests that need live network access (keyservers, AUR downloads)
export OMG_RUN_NETWORK_TESTS=1

# Enable tests that actually install/update packages (use with caution!)
export OMG_RUN_DESTRUCTIVE_TESTS=1
```

**`OMG_RUN_SYSTEM_TESTS=1` is not read-only.** On the Fedora and AUR lanes,
some system tests perform real package installs and removals on the host
once `OMG_RUN_NETWORK_TESTS=1` is also set (for example, the real-world AUR
dependency scenarios in `tests/aur_dependency_resolution.rs`).
`OMG_RUN_DESTRUCTIVE_TESTS=1` gates additional destructive tests, but its
absence does not guarantee that system tests leave the host unchanged.
Treat both opt-in tiers as host-mutating and run them only in a disposable
VM or container, never against a valuable host.

## Choosing a test target

- [version_tests.rs](version_tests.rs) covers package version comparisons.
- [update_integration.rs](update_integration.rs) exercises the update CLI.
- [error_tests.rs](error_tests.rs) exercises error handling.
- [integration_suite.rs](integration_suite.rs) covers multiple CLI workflows.
- [benches/](../benches/) contains Criterion benchmarks. The
  [benchmark guide](../benchmarks/README.md) explains how to compare workloads and cache states.

[CI](../.github/workflows/ci.yml) selects features and suites for each backend.
The [coverage workflow](../.github/workflows/coverage.yml) records its tool versions,
`cargo llvm-cov nextest` commands and exclusions.

## Debugging Failed Tests

### Enable Test Output

```bash
cargo test --test version_tests -- --list
cargo test --test version_tests test_real_arch_package_versions -- --nocapture
```

The first command lists test names. The second runs the selected test and shows
its output. Add `--test-threads=1` after the separator to serialize a target.

### Check Test Logs

```bash
# Run tests with logging
RUST_LOG=debug cargo test --test update_integration
```

### Use Rust Backtrace

```bash
# Get detailed backtrace on panic
RUST_BACKTRACE=1 cargo test --test error_tests
```

## Contributing Tests

### Writing a New Test

1. **Determine test type**: Unit, integration, system, or performance
2. **Choose appropriate file**:
   - Version parsing → `version_tests.rs`
   - Update logic → `update_integration.rs`
   - Error scenarios → `error_tests.rs`
   - Performance → `benches/` Criterion targets
   - General integration → `integration_suite.rs`
3. **Drive real seams**: the shared `common::run_omg` runner (isolated dirs)
   or direct `omg_lib` API calls — never a mock that only exists inside the
   test
4. **Add helpful assertions**: verify real behavior, not just "doesn't
   panic"; assert the specific message/exit code
5. **Document the test**: Explain what and why

## Troubleshooting

### Skip accounting

The shared skip helper writes `[omg-skip] <reason>` to stderr. Show captured
output to see it when a test returns successfully:

```bash
OMG_RUN_SYSTEM_TESTS=0 cargo test --test arch_tests pacman_integration::test_search_official_repos -- --exact --show-output
```

This marker counts only paths that call the helper. For static ignores, use
`cargo test --test version_tests -- --ignored --list` to list those cases
without running them.

### Live-service lanes (manual)

[security_real_world.rs](integration/security_real_world.rs) includes offline
checks and ignored tests that query external services. List the ignored cases
in the owning target before selecting one in a disposable environment:

```bash
cargo test --test real_world_integration -- --ignored --list
```

Consult the ignore reason and backend prerequisites of the selected test.
The [keyserver unit tests](../src/core/security/keyserver.rs) use offline fixtures.

## Resources

- [Rust Testing Book](https://doc.rust-lang.org/book/ch11-00-testing.html)
- [ALPM Documentation](https://archlinux.org/pacman/alpm.3.html)
- [OMG Architecture](../docs/architecture.md)
- [CLAP Derive](https://docs.rs/clap/latest/clap/)
