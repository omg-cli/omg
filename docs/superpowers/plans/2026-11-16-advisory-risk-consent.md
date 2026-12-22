# Advisory Risk Consent Implementation Plan

**Spec:** [advisory coverage design](../specs/2026-11-16-advisory-coverage-design.md)

## Owning implementations and tests

- Canonical review model & ID binding: [src/core/security/advisory_review.rs](../../../src/core/security/advisory_review.rs)
- Native Arch terminal confirmation & commit-time revalidation: [src/package_managers/alpm_ops.rs](../../../src/package_managers/alpm_ops.rs)
- Preflight & policy gates: [src/core/packages/service.rs](../../../src/core/packages/service.rs), [src/core/security/policy/mod.rs](../../../src/core/security/policy/mod.rs)
- Private-root Bubblewrap/PTY native consent drill (11 cases including Ctrl+C, SIGTERM, SIGHUP): [scripts/test-arch-advisory-consent.py](../../../scripts/test-arch-advisory-consent.py)

## Remaining work

- Full CLI/sudo/history/progress verification and foreground-change fault coverage.
- Runtime vendor applicability and activation gates; other native package backends (Debian, Fedora, macOS).
- Once npm admission is operational, install a verified OMG build in Windows WSL and prove default refusal + transaction-bound override on a known-vulnerable npm package without altering the user's existing Node/npm environment.
- Full immutable-base, public CI, and native acceptance before any release claim.
