# OMG Integration Test Suite

**Do not run the whole suite against a valuable host.** Some tests bypass the shared CLI runner, attempt runtime downloads, or call native package tools. `OMG_TEST_MODE=1` is not a filesystem, network, or privilege sandbox; run broad verification in a disposable container or VM without credentials or host package access.

## Running tests

Run a specific Cargo target in a disposable environment with the backend's build dependencies:

```bash
cargo test --locked --features arch --test version_tests
cargo test --lib
```

[Cargo.toml](../Cargo.toml) defines backend features; [.github/workflows/ci.yml](../.github/workflows/ci.yml) and [.github/workflows/coverage.yml](../.github/workflows/coverage.yml) define feature/suite selections and `cargo llvm-cov nextest` commands.

## Opt-in environment variables

```bash
export OMG_RUN_SYSTEM_TESTS=1       # real system access (pacman/ALPM/DNF)
export OMG_RUN_NETWORK_TESTS=1      # live network access (keyservers, AUR)
export OMG_RUN_DESTRUCTIVE_TESTS=1  # explicit package install/remove tests
```

**`OMG_RUN_SYSTEM_TESTS=1` is not read-only.** On Fedora and AUR lanes, combining it with `OMG_RUN_NETWORK_TESTS=1` performs real package installs/removals. Treat both opt-in tiers as host-mutating and run them only in disposable VMs or containers.

## Core targets

- [version_tests.rs](version_tests.rs), [update_integration.rs](update_integration.rs), [error_tests.rs](error_tests.rs), [integration_suite.rs](integration_suite.rs)
- [contracts/README.md](contracts/README.md) — contract manifest & coverage admission tests
- [benches/](../benches/) & [benchmarks/README.md](../benchmarks/README.md) — Criterion benchmarks
