# CI workflows and contract tests

| Maintainer question | Where to look |
| --- | --- |
| Which changes require a build, and which jobs run? | [Change classification](../scripts/ci-change-scope.py) and [CI job conditions](../.github/workflows/ci.yml) |
| Which distributions and architectures run in containers or virtual machines? | [Container matrix](../.github/workflows/distro-e2e.yml) and [QEMU matrix](../.github/workflows/qemu-matrix.yml) |
| What runs before and after a release? | [Release workflow](../.github/workflows/release.yml) and [release smoke checks](../.github/workflows/release-smoke.yml) |
| Which CLI promises have executable coverage? | [CLI and JSON contract tests](../tests/cli_doc_contracts.rs) and [CLI surface tests](../tests/cli_surface.rs) |
| Which compiler settings apply? | [Cargo profiles](../Cargo.toml) and [CI overrides](../.github/workflows/ci.yml) |

Use the [CLI reference](./cli.md) for user-facing behavior and the [service contract](../contracts/service-api-v1.json) for machine-readable interfaces.
