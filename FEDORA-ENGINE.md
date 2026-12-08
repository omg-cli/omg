# Fedora/DNF Engine

Correct package operations come first. Do not infer transaction speedups or cross-distribution performance from query timings.

## Research verdicts (2026-08)

- **RPM DB vs archive boundary:** SQLite `Packages.blob` starts with two big-endian lengths, index entries, and payload (no archive magic or RPM lead). Neither `rpmdb` nor `rpm` was adopted for the bounded DB reader.
- **Repo metadata:** RHEL 10 drops SQLite repo metadata; XML `primary.xml` (`rpmrepo_metadata` or `quick-xml` streaming) is the future-proof target. Do not invest in SQLite repo-metadata reading.
- **Target bar:** Competitive bar is `dnf5` (C++), via a daemon-held mmap index (same pattern as `debian_db` and `pacman_db`).

## Owning implementations and tests

| Capability | Source & tests |
| --- | --- |
| DNF/RPM backend, `omg size`, `omg why`, `omg blame`, native history recording | [src/package_managers/dnf.rs](src/package_managers/dnf.rs), [src/package_managers/dnf_advisory.rs](src/package_managers/dnf_advisory.rs) |
| Transaction history storage | [src/core/history.rs](src/core/history.rs) |
| Package service recording boundary | [src/core/packages/service.rs](src/core/packages/service.rs) |

Partial RPM failure recovery and exhaustive Fedora CLI coverage remain unverified outside the Fedora 44 QEMU fixtures.
