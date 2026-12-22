---
title: Release readiness
sidebar_position: 60
description: Checks maintainers complete before publishing a release
---

# Release readiness checklist

Use this checklist before tagging a release. Match each claim to its tested source, platform and artifact. A successful local build alone cannot establish runtime coverage or byte-for-byte reproducibility.

## Before tagging

- Run formatting and the relevant feature-scoped checks for the change. Use the [CI workflow](../.github/workflows/ci.yml) for the platform’s feature set, toolchain prerequisites, compiler flags and test selections. The [Cargo manifest](../Cargo.toml) and [toolchain pin](../rust-toolchain.toml) own the Rust requirement.
- Inspect the exact main commit’s [release evidence](../scripts/require-release-evidence.py), including coverage and the benchmark gate. Check for regressions in package operations and daemon lifecycle. A Linux backend run establishes Linux coverage; verify WSL separately before making a WSL claim.
- Check that changes to public behavior or build requirements are reflected in the [README](../README.md) and [contribution guide](../CONTRIBUTING.md). Keep candidate, staged-archive and published-archive results distinguishable.

## Before announcing delivery

- Confirm the [release workflow](../.github/workflows/release.yml) admitted the expected Linux and Apple Silicon archives and ran staged checks for the APT ABIs. For commands that require the daemon, verify the tested installation includes the matching `omgd`.
- Confirm the [collector](../scripts/collect-release-artifacts.sh) accepted the required archive set, checksum sidecars and SBOM. Review tag- and workflow-bound attestations and the lockfile check during SBOM generation.
- Record the actual published-archive smoke results, failures and artifact hashes. Describe only the platforms and artifacts those runs exercised. The release evidence supports artifact verification. Public documentation makes no SLSA-level or compliance-certification claim.

[Release operations](./release-operations.md) covers publication and R2 recovery. The [QA loop](./qa-loop.md) explains how failures are reported, and the [local QEMU guide](./qemu-local.md) describes guest evidence.
