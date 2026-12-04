---
title: QA issue loop
sidebar_position: 65
description: How smoke and QEMU failures become tracked issues
---

# QA issue loop

> **Who this page is for:** OMG maintainers and contributors. It documents release checks and evidence.
> It is not an everyday user guide. If you are new to OMG, start with
> [Getting started](./getting-started.md).

Release smoke and the QEMU matrix produce evidence for the selected platforms.
Trusted reporter jobs turn eligible failures into issues. A later pass does
not close an issue: an intermittent defect can pass on the same commit. Link
the fixing pull request with a GitHub closing keyword after verifying it.

## Execution lanes

Container and native macOS smoke tests exercise the release archives. QEMU tests exercise the CLI and daemon in guest systems. The workflows define the platforms, triggers, and artifact selection for each run. [Release smoke workflow](../.github/workflows/release-smoke.yml) · [QEMU matrix](../.github/workflows/qemu-matrix.yml)

## Filing and closing issues

The nightly smoke reporter and the trusted QEMU reporter file eligible failures. Look in the issue for the affected case, the original run, and a scrubbed excerpt when available. The run artifacts hold the full logs. Repeated failures update the open issue. A recurrence after closure can open a follow-up. [QEMU reporter](../.github/workflows/qemu-report.yml) · [Issue reporter](../scripts/qa-file-issue.sh)

## Agent runbook (the repeat part)

Start with the runbook in an open `qa-failure` issue. It supplies the rerun command and evidence paths for that case and architecture. Use the same release tag and any staged artifacts it identifies. Inspect the failure and verify that the proposed change addresses it before promoting a draft PR. [Issue runbook generator](../scripts/qa-file-issue.sh) · [Draft PR helper](../scripts/qa-open-pr.sh)

When a fix will ship in a release, check the publication gates for the exact commit. If a documentation-only change skipped a required check, dispatch that check at the release ref. [Release operations](./release-operations.md) · [Release workflow](../.github/workflows/release.yml)

## What the loop cannot cover (by design)

- `nested-container` inventory rows: guests have no docker-in-guest yet.
- `network,credentialed` rows: need a real token (`--allow-credentialed`
  is never passed in CI).
- `validation-pending` target flips: only on real-guest runs, never by
  editing expectations to match.
- Pixel screenshots of TUI commands: issues carry transcript excerpts
  (the honest "screenshot" for CLI output). True framebuffer captures
  would need a display device on the guests (`screendump` over VNC) or
  `script(1)` typescripts in containers — designed but not built; no
  fake screenshots are ever attached.
- Auto-fix PRs: intentionally not wired — opening PRs needs the human
  risk call first.

## One-time human bootstrap

- Create the `qa-failure` label.
- Add the `OMG_SMOKE_SENTRY_DSN` secret (smoke Sentry reporting; absence
  is a visible notice, not a silent no-op).

## Where to go next

- [Local QA pipeline](./qemu-local.md) gives commands and evidence paths.
- [Release operations](./release-operations.md) covers publication gates.
- [Troubleshooting](./troubleshooting.md) explains what to include in a failure report.
