---
title: CI security controls
sidebar_position: 98
description: Maintainer guide to CI gates, QEMU evidence, and failure reporting
---

# CI security controls

For maintainers assessing merge, release or guest evidence. A green PR, a successful push to main and a verified published archive answer different questions. Release admission checks the latest required main-push runs for the exact source commit. Legacy QEMU partitions are required by CI when selected in a manual dispatch. Check the run’s selected jobs before citing guest evidence. [Release admission](../scripts/require-release-evidence.py) · [CI workflow](../.github/workflows/ci.yml) · [Release readiness](./release-readiness.md)

## Repository enforcement

Compare GitHub’s live settings with the versioned [main ruleset](../.github/security-rules/main.json) and [release-tag ruleset](../.github/security-rules/release-tags.json). The main ruleset requests a PR, resolved conversations and successful checks. Its zero required approvals allow sole-maintainer operation. Report independent review only when it occurred. Document emergency changes, affected rules and restoration in a PR or issue. Publish a new version if a release needs correction.

Apply reviewed generated changelog and benchmark-history changes through a PR. For an independent debt-floor comparison, run `python3 scripts/debt-ratchet.py --base-revision <full-commit-sha>` with an exact ancestor. The [ratchet](../scripts/debt-ratchet.py) defines event identity, ancestry and baseline admission. The checker and workflow are themselves reviewable code.

## QEMU evidence admission

Use the [guest workflow](../.github/workflows/qemu-lane.yml) to identify the runner and the [local runner guide](local-ci-runner.md) for the restricted Fedora lane. Judge guest evidence against its image, boot and inventory.

| Evidence | What it supports |
| --- | --- |
| [Health and crash observation](../scripts/check-qemu-health.py) | The selected boot had a working observation channel at collection and passed the stated health checks. This does not establish delivery of an injected crash or uninterrupted monitoring. |
| [Inventory policy](../tests/qemu-inventory-policy.json) | The reviewed inventory digest governs case selection, network scope and permitted skips. Distinguish selected, executed, skipped and failed cases. |
| [Controller egress](../scripts/qemu-controller-egress.py) | The controller restricts destination addresses and ports. Public web endpoints remain reachable for mirrors and downloads. |
| [Storage fault tests](../scripts/qemu-storage-faults.py) | The named disposable-guest faults establish evidence for that operation and recovery path. Physical power loss requires separate testing. |

When changing inventory, review the TSV and proposed snapshot together. The [snapshot command](../scripts/add-qemu-inventory-snapshot.py) adds a digest-addressed entry while preserving historical inventories. New image signing keys require human review and hosted validation. [Image renewal](qemu-image-renewal.md)

## Failure reporting

The [reporting workflow](../.github/workflows/qemu-report.yml) isolates trusted default-branch reporting from PR-controlled artifacts. The [reporter](../scripts/report-qemu-workflow.py) owns admission, case fingerprints, aggregation and issue closure. Use the original job, attempt and evidence when investigating. An exit status alone cannot identify a root cause.

After changing the reporter, confirm an actual completed-run report before claiming GitHub delivery. [QA loop](./qa-loop.md) · [Security model](./security.md) · [Contributing](../CONTRIBUTING.md)
