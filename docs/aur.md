---
title: AUR support
sidebar_position: 11
description: Search, review, build, and update Arch User Repository packages
---

# AUR support

The Arch User Repository (AUR) contains build recipes submitted by Arch users. OMG can find and install these packages on an Arch backend. A recipe can run code during a build, so review it before you install it. See the [glossary](./glossary.md) if the terms here are new.

## What you need first

- An [Arch backend build](./installation.md). Other backends have no AUR build path.
- A regular user account and the tools needed to build the selected recipe. Run `omg` without `sudo`; an AUR build started as root is refused.
- An attended terminal for the default PKGBUILD review. The default build method also needs Bubblewrap.

## Search and install

```bash
omg search visual-studio-code
omg info visual-studio-code-bin
omg install --dry-run visual-studio-code-bin
```

`omg search` combines official repository and AUR matches on Arch. Pass `--no-aur` for an official-only search. Search results and AUR votes are source metadata, not a safety judgment. The remote AUR query has a four-second timeout; an unavailable AUR source can leave only official results.

Installing changes your system. After reviewing the preview and recipe, run:

```bash
omg install visual-studio-code-bin
```

OMG asks before the package transaction. `--yes` skips that normal confirmation but does not answer the separate attended approval for an archive with an install hook, setuid/setgid files, or file capabilities.

## What OMG checks

1. OMG fetches recipe sources without executing the PKGBUILD, then presents the source tree for review when `aur.review_pkgbuild` is enabled.
2. It hashes and rechecks the reviewed tree before the build. The default Bubblewrap path isolates the build home and environment and denies build network access unless configured otherwise.
3. It inspects output archives before installation. The inspector rejects unsafe paths, escaping links, special entries, and inconsistent or undeclared metadata.
   It also rejects ambiguous PAX/GNU metadata and data-bearing nonregular
   entries before passing archives to native libalpm. Capability classification
   uses the attribute name decoded by libarchive.
4. Outputs with privileged integration, such as install hooks, capabilities, systemd units, kernel modules, package-manager hooks, or `/etc` content, receive a second private build. The outputs must match byte for byte and require attended approval of their inspected paths and archive digests.
5. Accepted archive bytes move through a sealed in-memory handoff to the privileged transaction, which reinspects the staged bytes.

These checks reduce specific build and handoff risks. A reproducible malicious recipe remains malicious. A package hash is not a publisher signature. Check the recipe's source verification, including `validpgpkeys`, and the upstream project before trusting it. Read [security](./security.md) for the limits of grades and audit evidence.

For a split package, OMG selects the requested outputs and their transitive same-base runtime dependencies. Each sibling output must satisfy the declared version constraint; compatible runtime cycles select each output once. Unrelated sibling outputs are not installed.

Build and test dependencies are required before packaging. If a recipe names one of its own outputs as a build or test tool, OMG checks the installed package database against the full dependency expression. A missing or incompatible same-base prerequisite stops the plan with bootstrap guidance. Producing that sibling later cannot satisfy the current build. Install a compatible existing package or correct the recipe's dependency metadata before retrying. This distinction follows [makepkg's split-package build rules](https://man.archlinux.org/man/PKGBUILD.5.en#PACKAGE_SPLITTING).

## Review and unattended runs

PKGBUILD review defaults to on. With review enabled, a session without an interactive terminal fails before building. `omg install --review PACKAGE` or `omg update --review` forces review even when configuration has disabled it. Turning review off does not disable archive inspection or the separate exceptional privilege approval.

Do not assume `--yes` makes every AUR package suitable for CI. An archive that requires attended approval fails without a terminal. Use reviewed, pinned artifacts and test the exact recipe in your CI environment.

Review previews the PKGBUILD and lists supporting files with their hashes. Inspect
those files yourself; their hashes do not establish that they are safe. Source
symlinks must resolve inside the checkout. Source prefetch stops after fifteen
minutes, including servers that continue sending small amounts of data.

## Configure builds

The defaults below come from `src/config/settings.rs`. Edit your OMG configuration file, whose location `omg config path` prints.

```toml
[aur]
build_method = "bubblewrap"
build_concurrency = 1
review_pkgbuild = true
allow_network = false
allow_unsafe_builds = false
```

`build_method` also accepts `chroot` and `native`. Native builds require the explicit `allow_unsafe_builds` opt-in. Chroot devtools can execute recipe code on the host before isolation and require both unsafe and network opt-ins. They cannot enforce an offline build. Keep the default unless you understand those limits.

Build outputs, downloaded sources and compiler caches use private invocation
directories. Legacy `cache_builds`, `pkgdest`, `srcdest`, `ccache_dir` and
`sccache_dir` values remain accepted for compatibility, but shared storage and
persistent artifact reuse are disabled. `enable_ccache` and `enable_sccache`
enable invocation-local compiler caches. A higher `build_concurrency` uses more
CPU and memory and is not a guarantee of a faster build.

## Optional hardened profile

Enable the profile before installing AUR packages:

```bash
omg config set aur.security_profile hardened
omg config get aur.security_profile
```

The equivalent configuration is:

```toml
[aur]
security_profile = "hardened"
build_method = "bubblewrap"
review_pkgbuild = true
secure_makepkg = true
allow_network = false
allow_unsafe_builds = false
```

Conflicting settings fail instead of weakening the profile. Missing Bubblewrap
also fails. Source review still requires an attended terminal, and `--yes`
cannot skip its confirmation in hardened mode.

This profile rejects install hooks, setuid/setgid files, file capabilities,
`/etc` content and the privileged integration paths classified by OMG, such as
systemd units, kernel modules, ALPM hooks and polkit policies. The classifier
includes the documented local and runtime loader roots for systemd, udev,
tmpfiles, sysusers, module loading, polkit and D-Bus system services, along with
kernel-install configuration. It requires two
builds with separate output, source and compiler-cache directories to produce
identical archive hashes for every accepted output. Some legitimate AUR recipes
will fail these requirements. Use `standard` to restore the default profile.

Both builds use the same host toolchain and reviewed checkout. A deterministic
malicious program can pass. These checks do not authenticate the maintainer or
vet arbitrary code, and the profile only governs OMG operations. It does not
govern packages installed through yay, Aura or direct pacman commands. To refuse
AUR entirely, set `allow_aur = false` in your OMG `policy.toml`; see
[security](./security.md).

Advisory admission is a separate policy control. The hardened build profile does
not silently enable network access or change its offline build contract. To add
fresh final Arch advisory checks, select `advisory_requirement = "fresh_snapshot"`
and declare the applicable repository scopes in `policy.toml`; see
[security policy](./security.md#security-policy). AUR artifacts still have Unknown
distribution-advisory applicability. The privileged operation requires attended
confirmation of that gap for the exact final archive batch. That confirmation
is an exception to missing coverage, not a claim that the recipe was vetted.

Both profiles check each built archive against its MTREE inventory using the
official Rust ALPM parser. Paths, file types, permissions, regular-file sizes
and symlink targets must agree with the archive. Before installation, OMG checks
the native loaded package's file names, types, permissions and regular-file
sizes against that inventory. A profile exception cannot bypass malformed
metadata or an inventory mismatch.

Ordinary makepkg output is supported. Custom producers must use canonical
relative archive names and plain UTF-8 or one complete gzip member for MTREE.
Leading `./`, repeated separators and inner `./` in archive payload names are
rejected. Hard links must refer directly to an earlier regular payload file;
forward references and chains are rejected. Encoded and decoded MTREE each
have a 16 MiB limit, alongside archive entry and path limits. These are OMG
admission rules, so changing to `standard` does not disable them.

Privilege metadata has separate admission bounds: 8 KiB per capability value
before hex encoding, and 64 KiB per archive for retained privileged paths and
encoded capability values. The attended privilege summary has a 32 KiB display
limit. OMG refuses approval when the complete summary exceeds that limit,
even if each archive passes inspection. These are OMG compatibility limits,
not a claim that the metadata is a valid Linux capability. The [artifact inspector](../src/package_managers/aur/artifact_inspector.rs) records the inspection policy version with each result.

Inventory agreement does not vet program behavior or authenticate MTREE content
hashes. Native file-list agreement also does not prove successful extraction.
The sealed-byte handoff, source review and paired-build checks remain separate
controls.

## Update or remove

```bash
omg update --check
omg update --aur-only
omg remove visual-studio-code-bin
```

`--aur-only` checks and updates installed AUR packages without the official system upgrade. The regular `omg update` path also handles official updates. Removal follows the installed package database, subject to its dependency checks.

## If something goes wrong

| What you see | What to do |
| --- | --- |
| Review needs a terminal | Run the command in an attended terminal. Changing `review_pkgbuild` accepts the risk of unreviewed recipe code. |
| Bubblewrap is missing | Install Bubblewrap through your system package manager, then retry. |
| Source fetch or build fails | Keep the full error output. Check network access for source fetching, recipe checksums, and required build tools. |
| Sudo asks again after a long build | Complete the prompt as your regular user. The background refresh is conditional and cannot promise that credentials never expire. |
| A package asks for exceptional privilege approval | Inspect the archive warning. `--yes` cannot approve it. |

## Where to go next

- [Package management](./packages.md) covers the other package commands.
- [Configuration](./configuration.md) lists settings and paths.
- [History and rollback](./history.md) explains recovery limits.
- [Troubleshooting](./troubleshooting.md) explains what to include in a report.
