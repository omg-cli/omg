---
title: Under the hood
sidebar_position: 35
description: How the CLI, daemon, caches, AUR pipeline, history, and audit chain actually work
---

# Under the hood

> New to the terminal? Read [Getting started](./getting-started.md) first. The
> [glossary](./glossary.md) defines every term used here.

## Two programs, one workflow

The CLI runs package transactions. The daemon serves selected queries and refreshes status in the background. [Architecture](./architecture.md#request-path) · [Commands that need the daemon](./daemon.md#which-commands-need-it)

## How the CLI talks to the daemon

To diagnose a connection, run these commands under the account that uses OMG. The first prints the selected socket path. The second reports whether the daemon answers.

```bash
omg config get socket
omg daemon-status
```

For foreground logging, start `omg daemon --foreground` in a separate terminal. The [IPC guide](./ipc.md) explains socket permissions and protocol-version errors.

## The three caches, and what a "hit" means

A prompt count may reflect the last refresh. If the count disagrees with a package transaction you just completed, check the native package database. The [cache guide](./cache.md) explains snapshot freshness, direct-query fallbacks, and which files are safe to remove.

## Reaching the package database

On Arch, the CLI can search official packages and the AUR concurrently. Use these commands to isolate official results or request additional package metadata.

```bash
omg search ripgrep --no-aur
omg search ripgrep --detailed
```

A short result list can reflect stale repository data, disabled sources, or an AUR timeout. Check the enabled sources and compare with the native package tool. [Package search](./package-search.md) · [Platform backends](./architecture.md#package-backends)

## The AUR pipeline, gate by gate

An AUR entry is a recipe that will be executed, and its output archive can carry install
hooks and privileged files. OMG therefore treats both the recipe and the archive as
executable input and runs five gates:

| Gate | What it does | What it blocks |
| :--- | :--- | :--- |
| 1. Fetch | Downloads sources without executing the PKGBUILD | Recipe code running before you have seen it |
| 2. Review and build | Hashes the complete source tree, rechecks it, then builds in Bubblewrap with an isolated home, a cleared environment, and no build network by default | Network access, host environment leakage, writes outside the sandbox |
| 3. Inspect | Parses every output archive without extracting it | Traversal paths, duplicate entries, device/FIFO/socket members, escaping links, inconsistent metadata, undeclared or changed install hooks |
| 4. Rebuild | Rebuilds archives containing install hooks, capabilities, setuid/setgid files, systemd units, kernel modules, package-manager hooks, or `/etc` payloads in a second private invocation with the same `SOURCE_DATE_EPOCH`, and requires byte-identical output | A single build's accidental or deliberate output substitution |
| 5. Hand off | Copies accepted bytes into a sealed `memfd`; the privileged transaction accepts only that handoff and reinspects the staged bytes | Time-of-check/time-of-use swaps between inspection and installation |

```bash
omg install visual-studio-code-bin   # AUR entry; review is on by default
omg install --review some-aur-pkg    # force the review prompt even if configuration relaxed it
omg update --aur-only                # refresh AUR packages; leave official upgrades to pacman -Syu
```

An archive with `.INSTALL`, setuid/setgid files, or file capabilities needs a separate
attended confirmation. `--yes` does not answer that prompt, and unattended runs fail
before that archive reaches the privileged step.

**Limit:** matching hashes prove that two builds produced the same bytes. That is
correlation and tamper evidence, not a publisher signature; a malicious recipe that builds
deterministically still produces malicious output. Publisher verification is the
PKGBUILD's `validpgpkeys` job. See [AUR support](./aur.md) for the full policy.

## Managed developer tools

`omg tool install` applies one policy per ecosystem instead of inheriting whatever the
ecosystem does by default:

| Ecosystem | Default |
| :--- | :--- |
| npm | Stage with lifecycle scripts disabled, run npm signature verification, then activate |
| Python | Dedicated virtual environment, wheels required |
| Cargo | `--locked`, so the dependency graph matches the lockfile |
| Go | CGO off, automatic toolchain download off, checksum and proxy policy set |

```bash
omg tool install prettier    # npm-backed: scripts stay disabled while staging
omg tool install httpie      # Python-backed: isolated virtual environment
omg tool list                # everything OMG manages on this machine
```

**Limit:** these policies apply to OMG's own install path. They do not change a separately
invoked `npm install`, and they do not sandbox a project task you run yourself.


## Environment records and drift

`omg env capture` writes `omg.lock`, which contains:

- the versions of the registered runtimes and tools that the probe finds on this machine;
- the explicitly installed packages reported by the backend;
- a schema version, a timestamp, and a SHA-256 fingerprint computed over the normalized
  runtime and package lists.

```bash
omg env capture                                      # write omg.lock in this directory
omg env check                                        # compare the record with this machine
omg env sync https://gist.github.com/USER/GIST_ID    # adopt a record; back up a differing local file
```

Capture needs an Arch, Debian, or Fedora package backend. On Fedora, OMG uses DNF’s install reasons to identify explicitly installed packages. If the build lacks a supported backend, capture returns an error.

**Limit:** a record is inventory, not a recipe. Neither `check` nor `sync` installs
anything or reproduces an identical machine, and dependency resolution is not replayed.

## History, rollback, and cached artifacts

Every recorded transaction is one entry in `history.json`:

```json
{
  "id": "…",
  "timestamp": "2025-11-11T19:46:40Z",
  "transaction_type": "Update",
  "success": true,
  "changes": [
    { "name": "ripgrep", "old_version": "14.1.0", "new_version": "14.1.1", "source": "extra" }
  ]
}
```

Writes go through a temporary file and a rename under a cross-process lock. The live file
is capped; retired entries move to a sibling `.archive.jsonl` instead of being dropped.

```bash
omg history --limit 5
omg history --type update --search ripgrep --from 2026-09-01
omg rollback 0a1b2c3d             # needs the earlier version still to be available
omg clean --cache --dry-run       # review package archive cleanup
```

On Arch, `omg clean --cache` checks the last 30 days of history and warns when
cleanup may remove older versions used by rollback. The warning does not keep
those archives. Keep a backup of any exact older archive you may need.

**Limit:** rollback reinstalls an earlier recorded version. It needs backend support, the
old package still being available, and a dependency set that still accepts it. It is not a
filesystem snapshot, and `omg clean --all` can remove artifacts a rollback would need.

## The audit chain

Security-relevant events are appended to a JSONL log whose entries carry `prev_hash` and
their own chain hash:

```text
entry N: { …, "hash_version": 1, "prev_hash": hash(entry N-1), "hash": sha256(versioned fields) }
```

The verifier supports retained legacy entries and checks the encoding version on newer ones. The [audit entry encoder and verifier](../src/core/security/audit/mod.rs) define which fields are hashed and how legacy entries link to later ones.

Writers read the last hash under a lock, so two concurrent processes cannot fork the
chain. `omg audit verify` recomputes the linkage and reports the first entry that does not
match.

```bash
omg audit verify                          # recompute the chain, report the first break
omg audit log --limit 20 --severity warning
```

**Limit:** the chain proves internal consistency, not authorship or completeness. Anyone
who can rewrite the file can also recompute the chain. Treat it as tamper evidence for
local review, not as an independently anchored record.

## Privilege and handoffs

Start package operations as your regular user. OMG can request elevation for the system
transaction after review. AUR builds require an unprivileged account. The
[privilege helper](../src/core/privilege/mod.rs) checks executable paths and filters the
environment used by the elevated process.

```bash
omg install ripgrep
```


## Reading a result correctly

- **Exit status** is the machine-readable outcome. `omg doctor` exits 1 when it finds an
  issue, and a drifted `omg env check` exits non-zero. Branch on the status, not the text.
- **`--json`** is accepted by the parser, but not every command implements a stable
  schema. Check the specific command before parsing its output.
- **Prompt counters** use a cached snapshot when it passes validation, then take a
  fallback path when it does not. Shell hooks can print zero for some counters
  without a valid snapshot. Use the native package tool when you need a current count from the package database.
- **Dry runs** preview a plan. They are not a safety verdict about the resulting package.

## Source map

| Question | File |
| :--- | :--- |
| Which commands and options exist? | `src/cli/args.rs` |
| How is a project task resolved? | `src/core/task_runner.rs` |
| How does the daemon frame messages? | `src/daemon/protocol.rs` (see [IPC](./ipc.md)) |
| How is the prompt snapshot laid out? | `src/core/fast_status.rs` |
| What does a lockfile contain? | `src/core/env/fingerprint.rs` |
| How is history recorded? | `src/core/history.rs` |
| How is the audit chain built? | `src/core/security/audit.rs` |
| Where do paths come from? | `src/core/paths.rs` |

## Where to go next

- [Architecture](./architecture.md) for the component-level view.
- [Security](./security.md) for what audit evidence does and does not prove.
- [Troubleshooting](./troubleshooting.md) for bounded repairs when something fails.
- [Glossary](./glossary.md) for any term used above.

**Limit:** the sandbox covers OMG's build path, not the rest of your machine. Running OMG
itself with `sudo` to work around an error is never the intended fix.
