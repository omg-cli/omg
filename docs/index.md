---
title: OMG documentation
sidebar_position: 1
description: Manage system packages, project runtimes, and environment records
---

# OMG documentation

OMG manages system packages, developer tools, runtime versions, and project tasks from a
terminal. Current releases target Arch Linux, Debian, Ubuntu, Fedora, and Apple silicon
macOS. Some commands depend on the package backend, so check a feature's page before
using it on a new system.

**New to the terminal?** Start with [Getting started](./getting-started.md). It explains the words and shows what you should see after each step. Look up anything unfamiliar in [the glossary](./glossary.md).

**OMG is in public beta (`v0.2.0`).** Command surfaces, configuration keys, and on-disk formats may still evolve as beta feedback arrives. Keep your native package tools available, and use a machine you can reinstall while you try out package changes.

## Start here (entry-level)

1. [Getting started](./getting-started.md) — a first walkthrough that assumes nothing.
2. [Installation](./installation.md) — pick the right download and install OMG.
3. [Quickstart](./quickstart.md) — choose a runtime and run a task in a project you already have. It does not change system packages.
4. [Cheat sheet](./cheatsheet.md) — the everyday commands on one page.
5. [FAQ](./faq.md) — short, plain answers to common questions.

## For AI assistants and automated tools

- [Repository `llms.txt`](../llms.txt) — concise structured index of this repository.
- [Public `llms.txt`](https://getomg.dev/llms.txt) and [`llms-full.txt`](https://getomg.dev/llms-full.txt) — structured index and complete plain-text handbook.
- [Documentation manifest](https://getomg.dev/docs/manifest.json) and [JSON search](https://getomg.dev/docs/search.json?q=security) — machine-readable section links.
- [Documentation MCP server](https://getomg.dev/mcp) — Streamable HTTP MCP endpoint for searching and reading OMG docs directly.

## Find the right guide

| You want to... | Read |
| --- | --- |
| Search for, install, update, or remove a system package | [Packages](./packages.md) and [package search](./package-search.md) |
| Use community build recipes on Arch | [AUR](./aur.md) |
| Choose a runtime or install a developer tool | [Runtimes](./runtimes.md), [mise compatibility](./mise-compatibility.md), and [CLI reference](./cli.md) |
| Run a task already defined by a project | [Task runner](./task-runner.md) |
| Switch versions when you enter a folder | [Shell integration](./shell-integration.md) |
| Capture, compare, or share an environment | [Workflows](./workflows.md), [portable environments](./environment-portability.md), and [team setup](./team.md) |
| Check vulnerabilities, export an SBOM, or inspect audit records | [Security](./security.md) and [enterprise report limits](./enterprise.md) |
| Use a container or the terminal dashboard | [Containers](./containers.md) and [dashboard](./tui.md) |
| Investigate a failure or an earlier package change | [Troubleshooting](./troubleshooting.md), [history](./history.md), and [cache](./cache.md) |
| Look up every command or setting | [CLI reference](./cli.md) and [configuration](./configuration.md) |

## How OMG works

[Under the hood](./under-the-hood.md) explains the package backends, optional daemon,
runtime selection, AUR checks, and local audit records. For implementation details,
read [architecture](./architecture.md), [daemon](./daemon.md), [IPC](./ipc.md), and
[cache](./cache.md).

## Look up a command or setting

- [CLI reference](./cli.md).
- [Cheat sheet](./cheatsheet.md).
- [Glossary](./glossary.md) — what every technical word in these docs means.
- [Configuration](./configuration.md).
- [FAQ](./faq.md).
- [Migration from yay](./migration/from-yay.md).
- [Update notices](./update-notices.md) and [organization migration](./organization-migration.md).

## Understand the boundaries

Release targets are Linux x86_64 for Arch, Debian, Ubuntu, and Fedora, plus macOS ARM64. Windows use is through WSL, not a native Windows backend. An available backend does not imply equal command coverage. See [installation](./installation.md) for artifact-specific limitations.

Environment capture records inventory. Sync shares a lockfile and checks drift; it does not reconstruct identical machines. Security exports are plaintext evidence inputs, not compliance certifications. SLSA-named artifact checks do not establish SLSA build levels. These distinctions are documented in [security](./security.md) and [team workflows](./team.md).

Performance depends on the operation, backend, query, and cache state. Read [benchmark methodology and raw evidence](../benchmarks/README.md) rather than treating local measurements as universal speedups.

## Operate and contribute

- [Architecture](./architecture.md), [daemon](./daemon.md), [IPC](./ipc.md), and [cache](./cache.md).
- [Performance investigation](./performance-tips.md).
- [CI workflows and contract tests](./ci-cd-architecture.md).
- [Release operations](./release-operations.md) and [release readiness](./release-readiness.md).
- [Local QEMU checks](./qemu-local.md), [macOS QEMU notes](./qemu-macos.md), and [QA loop](./qa-loop.md).
- [Contributing](../CONTRIBUTING.md) and [changelog](./changelog.md).
- [Documentation style](./documentation-style.md) if you write or edit a page.

Historical changelogs, dated investigations, and audit reports describe their recorded state, not current feature guarantees. Dated research is kept for provenance and is linked here so it is not mistaken for current guidance:

- [August 2026 technical-debt findings and subsequent fixes](./TECH-DEBT-REVIEW-2026-08-31.md)
- [November 2026 Arch audit and outstanding acceptance evidence](./arch-audit-2026-11-11.md)
- The September 2026 security and quality plan is preserved in the [audit evidence archive](./benchmarks/agent-instruction-ablation-2026-12-04-evidence.zip) under `sources/september-audit.md`. See the [original revision](https://github.com/omg-cli/omg/tree/5b381d71460788a13af8e6edb148f99dcf7a524b) and [December review](./benchmarks/agent-instruction-ablation-2026-12-04.md).
- [Wave-12 fleet audit plan](https://github.com/omg-cli/omg/blob/54f1ab1869d42a543a9db5168dea9af500d0d6c4/WAVE12-BLOCKERS.md)
- [v0.1.225 security release plan](https://github.com/omg-cli/omg/blob/b59af76393babd0df77f858f1c877cfbcdc798a2/docs/superpowers/plans/2026-11-16-security-beta-batch.md) and [decision ledger](./superpowers/plans/security-beta-decisions.tsv)
- [CLI audit handoff, 2026-11-24](https://github.com/omg-cli/omg/blob/a958392696ce17c97d7c124dee61cb01292237c6/handoff.md)
- [September delivery review](https://github.com/omg-cli/omg/blob/b30fea266fb21df51f671892000a1b19e37039f3/docs/ci-cd-review.md)
- [Rust CI/CD best practices, 2025-2026](https://github.com/omg-cli/omg/blob/b30fea266fb21df51f671892000a1b19e37039f3/docs/ci-cd-best-practices-2025.md)
- [CI/CD deep research, 2026-09-19](https://github.com/omg-cli/omg/blob/b30fea266fb21df51f671892000a1b19e37039f3/docs/ci-cd-deep-research-2026-09-19.md) with its raw job and source data ([jobs.csv](./ci-cd-research-2026-09-19-jobs.csv), [sources.json](./ci-cd-research-2026-09-19-sources.json))
- [CI/CD review, 2026-09-19](https://github.com/omg-cli/omg/blob/b30fea266fb21df51f671892000a1b19e37039f3/docs/ci-cd-review-2026-09-19.md)
- [Consolidated CI/CD audit and QEMU verification roadmap, 2026-09-20](https://github.com/omg-cli/omg/blob/b30fea266fb21df51f671892000a1b19e37039f3/docs/ci-cd-consolidated-audit-2026-09-20.md)

[Report a bug](https://github.com/omg-cli/omg/issues) with your version, distribution, command, and redacted output. Report vulnerabilities privately using [SECURITY.md](../SECURITY.md).
