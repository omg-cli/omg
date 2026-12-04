---
title: Local QA pipeline
sidebar_position: 62
description: Run release smoke and QEMU guest checks from a checkout
---

# Running the QA pipeline locally

> **Who this page is for:** OMG maintainers and contributors. It documents the local virtual-machine test environment.
> It is not an everyday user guide. If you are new to OMG, start with
> [Getting started](./getting-started.md).

The local scripts let you test a candidate from a checkout without waiting
for hosted CI. The GitHub workflows run the corresponding release smoke and
QEMU paths and retain evidence. Local failures can open issues; the trusted
hosted reporter closes an issue only after a qualifying passing push to
`main`. See [the QA issue loop](./qa-loop.md).

## Prerequisites

- Linux x86_64 with KVM (`/dev/kvm` readable+writable), Docker, `jq`,
  authenticated `gh`, and coreutils. Guests need ~3 GB RAM and several GB
  of image downloads. Container smoke also supports Podman; QEMU uses Docker.
  On a self-hosted runner, add the service account to the group that owns
  `/dev/kvm` (check `stat -c '%G' /dev/kvm`), then restart the runner service
  so its existing process inherits the new group. Verify the service process's
  groups and read/write access as that account. A temporary device ACL can
  disappear if another WSL distro updates the shared `/dev/kvm` between
  workflow steps. OMG's Ubuntu WSL runner uses the private ext4 alias in
  [Local CI runner](./local-ci-runner.md) instead.
- ARM legs: an aarch64 host with working KVM; a runner label alone does not
  prove `/dev/kvm` is available. KVM
  cannot cross architectures, so x86_64 hosts fail ARM legs closed
  instead of emulating.
- macOS legs: any Mac with Homebrew; no container engine needed
  (`--executor native` runs on the host, which CI keeps disposable —
  locally, know it installs/removes the `tree` probe package).
- One-time: `gh label create qa-failure --description "Automated QA pipeline failures" --color B60205`
  (filing targets this label). Optional Sentry reporting reads
  `~/.config/omg-smoke/sentry.json`, `OMG_SMOKE_SENTRY_CONFIG`, or
  `OMG_SMOKE_SENTRY_DSN` when no file is configured.
  See [reporter configuration](../scripts/README.md#optional-sentry-reporting).

## Controller cost and transport boundaries

Docker runs the disposable QEMU controller: it supplies QEMU, image tools and
the SSH client. The distro under test boots inside QEMU. Controller storage,
guest base images, trial overlays and Rust build caches are separate costs.

The October 3, 2026 audit measured the existing amd64 controller pin
`debian:trixie@sha256:6788062a1b42ac281f053ac876170b79a3eaed5d61383b8ed7eaca6c6965f3b1`:

| Observation | Measured cost | Limit |
| --- | --- | --- |
| Registry layer content | 49,337,828 compressed bytes | Streamed, digest-checked and discarded; excludes Docker unpack/import. |
| Cached controller setup | 96 added package identities, two version changes; about 26.4 seconds for apt download/install | One local observation; excludes the initial image pull. |
| Prepared controller writable files | 271,114,240 bytes | Docker file sizes, not allocated filesystem or Windows VHD bytes. |

See the [setup evidence](https://github.com/omg-cli/omg/issues/611#issuecomment-5966012686)
and [registry measurement](https://github.com/omg-cli/omg/issues/611#issuecomment-5966465545).
These figures do not establish hosted timings or a prebuilt-image speedup.
Keep the current controller pin while evaluating that tradeoff; a replacement
image needs its own provenance, storage budget and measured benefit.

Vsock readiness is still experimental. On the audited WSL runner, vhost device
ownership, features and CID assignment succeeded both on the host and in the
controller, but the controller's AF_VSOCK socket creation failed with `EPERM`.
[Docker's default security policy](https://docs.docker.com/engine/security/seccomp/)
blocks that socket family. Device mappings alone therefore do not establish a
working SSH transport. The [capability spike](https://github.com/omg-cli/omg/issues/611#issuecomment-5966386812)
did not boot a guest or prove clone readiness. Any transport extension must
account for this policy boundary without silently disabling confinement.

A separate local namespace probe also found a seccomp boundary for
`unshare(CLONE_NEWUSER | CLONE_NEWNET)`. The actual kernel filter from Docker
29.8.1's builtin profile returned `SECCOMP_RET_ERRNO | EPERM` for that call.
Replaying the captured filter in a short-lived native process reproduced the
refusal while preserving an allowed control syscall. See the
[filter read-back and kernel replay](https://github.com/omg-cli/omg/issues/611#issuecomment-5973676486).
This is evidence for the audited WSL controller, not a claim about every runner
or the older passt startup failure. Installing passt or mapping a device alone
does not resolve this syscall boundary. Keep transport adoption pending a
reviewed confinement design and real guest/egress checks. The
[kernel seccomp contract](https://docs.kernel.org/userspace-api/seccomp_filter.html)
defines the returned action; it is separate from guest network readiness.

## What to run

Before transaction baselines are frozen, the disposable guest installs its
systemd crash collector and runs `provision-qemu-crash-channel.py` as guest
root. The provisioner refuses other virtualization environments. It persists
only the vendor's validated `core_pattern` and positive `core_pipe_limit`,
starts the real coredump socket and verifies the current boot's capability.
Debian's exact vendor RLIMIT literal is accepted in the same handler ABI as
`%c`; arbitrary handlers, argument literals, missing sockets and failed
processors remain refused. No host sysctl or journal is changed. Each trial
and the resumed guest must independently pass the boot-scoped health gate;
collector installation alone is not health or product acceptance.

The x86-64 QEMU `all` profile selects Arch, Debian 12, Debian 13 (Trixie),
Ubuntu and Fedora. The ARM `all` profile selects Debian 12, Ubuntu and Fedora;
Arch and Trixie ARM are unsupported. The suite creates one result row for
every selected guest before running it. A failed guest or missing result
keeps the suite unsuccessful. The
[workflow selection and suite regressions](../tests/test_qemu_workflow.py)
exercise those boundaries without downloading images or booting guests.

Trixie requires native APT 7 for both `omg` and `omgd`. Before either product
entrypoint executes, the ordinary guest user records the trusted dynamic
loader's [`--list` output](https://man7.org/linux/man-pages/man8/ld.so.8.html).
The [host evidence validator](../scripts/qemu-apt-abi-evidence.py) checks the
two binary hashes against the native archive and binds the raw dependency
logs and Debian 13 identity to the selected probe source. This dependency
check is one prerequisite; passing it does not establish the lifecycle,
inventory, advisory, fault or reset-transaction results.

### ARM runner configuration

The workflow repository variable `OMG_QEMU_ARM_RUNNER` selects a single runner
label for both the ARM health job and ARM guests. When unset it defaults to
`ubuntu-24.04-arm`. In historical run `34778845877`, the three ARM guest
jobs lacked `/dev/kvm` on that default label. This is evidence about that
run, not the current runner; a label does not establish KVM availability.
Do not configure a replacement label until a matching runner is available.

The selected runner must run native Linux aarch64, provide Docker, Bash,
Python 3, jq and the existing harness prerequisites, and let its job user open
`/dev/kvm` read/write with KVM API version 12. Every runner matching the label
must satisfy this contract: health and guest jobs may land on different
machines. Use disposable isolated runners suitable for executing PR-controlled
code with Docker and KVM access.

The rollout plan is to provision and verify the ARM runner, assign its single
label to `OMG_QEMU_ARM_RUNNER` in repository Actions variables, then manually
dispatch a staged ARM run and inspect the health result and all selected guest
evidence. The checked-in pull-request selection excludes this configurable
runner. This editable workflow condition is not a runner authorization boundary:
before registering self-hosted capacity, restrict which workflows and actors may
use it through runner policy. A pull request can change workflow conditions.
The health job checks architecture, device access and the KVM API before ARM
builds begin. It does not change device permissions or enable emulation. ARM
builds still use the existing hosted CPU runner labels; ARM guest jobs use the
configured KVM runner label and repeat their own device checks. The summary
requires both ARM health and selected guests to succeed. Missing, skipped or
failed selected ARM health cannot produce a passing matrix.

ARM health is independent of x64 jobs. A manually dispatched staged `arch=all` run can therefore
produce x64 evidence while failing visibly for unavailable ARM capacity. A
staged `arch=x64` run requests only x64 coverage and skips ARM health and builds.

### Dispatch and evidence

The hosted `QEMU Matrix` workflow is also a supported verification route when
the workstation has no Linux/KVM environment. Push the candidate to a review
branch, then dispatch that branch with `staged=true`, `distro=all`, and
`arch=all`. Staged jobs build and run library and binary unit tests from the
selected commit before booting guests. Coordinator, issue-filing and reporting
fixtures must pass before guest builds begin. A published-release run checks the
published binaries, not uncommitted workstation changes.

The workflow resolves its tag once, records source and artifact provenance,
and rejects skipped selected guest jobs. Download the per-distro evidence and
inspect inventory skips as well as the final job result. The main CI sandbox
lane additionally requires explicit namespace, isolation and root-handoff
regressions; QEMU lifecycle success is not a substitute for that lane.

Hosted Sentry configuration uses `OMG_SMOKE_SENTRY_DSN` through an environment
variable and a private runner-temporary file. Guest reporting logs show intake
acceptance or failure. A separate `qemu-matrix-workflow` fallback reports failed
builds and other failures before guest reporting can run. Its `ubuntu` distro
identifies the coordinator, not a failed guest; the accompanying context file
contains job outcomes, commit and workflow URL. Missing secrets are visible
notices, and delivery failure never converts failed tests into success.

Pull-request jobs do not receive the Sentry secret. Their evidence artifacts and
CI status remain available; scheduled and manually dispatched runs retain Sentry
reporting. `GH_TOKEN` is limited to release resolution/download and nightly issue
filing. The hosted x86 runner grants KVM access only to its job user through an ACL.

Uploaded QEMU evidence includes diagnostic file types only. Private guest keys,
cloud-init configuration and disks retained after failed cleanup are excluded.

Audit pins without booting anything (fast, always works):

```bash
./scripts/benchmark-qemu.sh --print-pins
```

Fast hermetic gate before any guest (runs the fixture suites):

```bash
./scripts/test-release-smoke.sh
./scripts/test-qa-file-issue.sh
```

Container smoke against your local build (no release needed) — package
exactly like `.github/workflows/release.yml` does, then:

```bash
./scripts/release-smoke.sh --release vX.Y.Z --distro all --staged-dir <dir>
```

Native macOS smoke needs an independent archive digest pin before it can
execute a release binary on the host. Follow the commands in
[macOS release smoke](./qemu-macos.md#run-a-published-archive-locally).

Full QEMU guests (needs KVM + Docker):

Fedora requires the `fedora-sqlite-x86_64-*` artifact from a successful native
SQLite supply job on the exact checkout revision. Extract it into `<sqlite-bundle>`
and verify it before booting. Failed-build diagnostic artifacts are not admissible.
Use the `aarch64` artifact and architecture on a native ARM host.

```bash
python3 scripts/fedora-sqlite.py verify <sqlite-bundle> --arch x86_64 --revision "$(git rev-parse HEAD)"
```

The driver installs the reviewed RPMs and verifies the library before and after
lifecycle checks and after all selected guest work. The existing image, inventory
and guest health gates remain required.

```bash
./scripts/benchmark-qemu.sh --distro all --fedora-sqlite-bundle <sqlite-bundle> --release vX.Y.Z --staged-dir <dir> --inventory-policy tests/qemu-inventory-policy.json --image-policy tests/qemu-image-provenance/manifest.json --inventory-tiers hermetic,container --inventory-allow-mutations --inventory-isolate-hermetic --restrict-egress --benchmark --benchmark-transactions 1 --storage-faults
./scripts/benchmark-qemu.sh --arch aarch64 --distro debian --release vX.Y.Z --staged-dir <arm-dir> --inventory-policy tests/qemu-inventory-policy.json --image-policy tests/qemu-image-provenance/manifest.json --inventory-tiers hermetic,container --inventory-allow-mutations --inventory-isolate-hermetic --restrict-egress --benchmark --benchmark-transactions 1 --storage-faults  # ARM host only
```

Nightly-equivalent (published release + all safe tiers, x86_64 KVM host):

```bash
for distro in arch debian debian-trixie ubuntu fedora; do
  sqlite_args=()
  [[ "$distro" != fedora ]] || sqlite_args=(--fedora-sqlite-bundle /path/to/verified-sqlite)
  python3 scripts/prepare-qemu-release.py --tag vX.Y.Z --distro "$distro" --destination "published-$distro"
  ./scripts/benchmark-qemu.sh --distro "$distro" "${sqlite_args[@]}" --release vX.Y.Z --release-dir "published-$distro" --inventory-file "published-$distro/cases.tsv" --inventory-policy tests/qemu-inventory-policy.json --image-policy tests/qemu-image-provenance/manifest.json --inventory-tiers hermetic,qemu,container,network,pty --inventory-allow-mutations --inventory-isolate-hermetic --restrict-egress
done
```

Use the isolation options when judging parity with hosted CI. Without
`--inventory-isolate-hermetic`, an Arch `audit` row can fetch live advisories
and fail its intentionally offline-source oracle even though the product is
working; the hosted matrix runs that row in a separate network namespace.
Hosted CI also runs `scripts/check-qemu-runner-isolation.py` before booting a
guest. A WSL session with the Windows drive visible at `/mnt/c` fails that
host-isolation check, so local guest results from such a session do not certify
the hosted runner's filesystem containment.

Published runs use the inventory from the release tag's resolved commit, with its
revision and SHA-256 recorded in provenance. Staged builds use the current source
inventory. This avoids testing an older release against commands added later.
The harness still comes from the selected workflow revision. An inventory failure
fails the run and reports its own case; it does not overwrite a passing lifecycle.

The package lifecycle also requires a nonempty privileged audit log and runs
`omg audit verify` against it. Directory modes and verification output are saved
under guest evidence. See [Linux audit storage and migration](security.md#audit-logging).

For a focused timing comparison, add `--parallel-runtime-installs` to a run
with inventory, `--inventory-isolate-hermetic`, and `--restrict-egress`.
The pilot enables it only for automatic staged Fedora x86-64. Package and
service cases finish first. Rust then runs in a separate SSH session from the
serial Python, Node, and Go cases. Each live install retains its own data,
home, temporary files, receipt, and timeout. Compare the
`runtime-install-phase` timing in `inventory.log` with the serial runtime row
receipts on the same source, image and runner. Continue comparing the complete
guest duration and required result when judging whether to expand it.

## What inventory results prove

The current inventory has 213 rows: 170 hermetic-tier contracts, 35
container-tier contracts, and 8 rows in other or combined tiers. Eight rows
are declared scenarios without executable guest proof. The `hermetic`
tier names the fixture-based Rust test contracts. Running these rows in a
real guest is not hermetic: runtime downloads and other network operations
still need network access. Guest images are pinned, but package index refreshes
use live repositories. Saved repository hashes and package versions identify the
observed run, not a promise of identical future repository contents.
Do not report all commands tested when declared,
credentialed, or otherwise gated rows were skipped.

The inventory is a scenario list, not a behavioral-coverage percentage. A
successful exit, a help response, or syntactically valid JSON does not establish
the result of a package transaction. For package and status rows, compare OMG
with the guest's [pacman](https://man.archlinux.org/man/pacman.8.en),
[dpkg-query](https://manpages.debian.org/bookworm/dpkg/dpkg-query.1.en.html),
[APT candidate selection](https://manpages.debian.org/bookworm/apt/apt-cache.8.en.html),
or [DNF5 repoquery](https://dnf5.readthedocs.io/en/latest/commands/repoquery.8.html),
and inspect the resulting native database after mutations. The `info pacman`
row compares version and source with each guest's native catalog. The `doctor` row
also binds its backend identity to the guest's `/etc/os-release`;
[the os-release specification](https://www.freedesktop.org/software/systemd/man/latest/os-release.html)
allows that file to be a relative symlink. Current QEMU guests exercise Arch,
Debian 12, Ubuntu 24.04 and Fedora 44. The documented Debian 13 and Ubuntu
26.04 APT 7 targets, many runtime managers beyond Node/Python/Go, positive
advisory fetch/scoring, and declared network/interactive rows still require
guest evidence. They receive no credit from a passing four-distro matrix.

The runner validates the inventory before executing commands. It replays
per-row prerequisite chains in fresh working directories, expands `${ROOT}`
as a literal fixture path, and checks declared JSON and artifact assertions
when the command succeeds. A known defect remains a failure, not a pass.
The guest fixture provides Podman on Fedora and requires no container engine on
the other three images. Container command exit expectations reflect that fixture.
An unexpected engine configuration fails setup rather than changing expectations.
Fedora's `update --fast` and `update --turbo` rows build versioned RPMs in
the disposable guest and temporarily restrict DNF to one local repository.
The fast row begins with stale cached metadata and requires a refreshed upgrade;
the turbo row begins with cached metadata and RPM content. Both require the
native RPM version to change from 1 to 2, a matching DNF upgrade history entry,
and no unrelated installed-package changes. The fixture restores DNF policy and
removes its package after each row. See the [DNF5 cache rules](https://dnf5.readthedocs.io/en/latest/misc/caching.7.html).
The offline daemon row runs first because switching repository policy expires
DNF's warm user cache even after the original policy is restored. The turbo
fixture publishes version 3 after caching version 2, so an online upgrade
cannot satisfy its version-2 oracle.
Gated or failed prerequisites block their dependents. Missing receipts,
transport failures, and empty execution selections fail the harness.

The five license rows use distro-specific checks. On Arch, the oracle reads
the documented [ALPM local database fields](https://man.archlinux.org/man/alpm-db-desc.5.en)
and cross-checks installed names and versions with `pacman -Q`. It compares
audit JSON/CSV package identities and licenses, known license categories,
enterprise assignment counts, and export permissions. The MIT-filtered row
uses an allowlist that admits no installed license: it must still report policy
violations for the entire installed inventory, including packages hidden by
the filter. Complex license expressions do not yet have complete independent
category checks. On Debian, Ubuntu, and Fedora, these commands must give the
specific unsupported-backend error and leave no license report or export.
Those passes prove refusal behavior, not license-scanning support.

A guest-side supervisor records completed CLI exits separately from executor
exits. A CLI returning 125 is not a timeout-tool failure. Guest-side deadlines
terminate commands independently of SSH. Each row
retains stdout, stderr, prerequisite output, and a completion receipt under
`inventory/rows/`. `inventory/input-sha256.txt` identifies the runner, TSV, and license oracle.
`inventory/metadata.json` records the binary path, tiers, deadlines, and opt-ins. Existing inventory evidence cannot be overwritten.
Working directories and installed runtime state disappear with the guest;
only cwd-local fixtures are isolated per row, not the guest's home directory
or package database. Native ARM and macOS results require their own runners.

Failed Fedora package install/remove rows retain native history, RPM identity,
and kernel output. Before querying history, the runner also samples at most
24 KiB from the default root DNF5 log, `/var/log/dnf5.log`. It emits only file
metadata and the count of the fixed pipe-creation error signal. It does not
export raw log text. Symlinks, hard links, and special files are refused, and
each probe has a two-second deadline with a one-second kill grace period.
Missing logs and custom log directories remain unavailable. A zero count
does not exclude errors outside the sample. The tail is not UUID-correlated
and does not establish why the failed transaction remained Started.
Upstream [DNF5 starts history before creating the scriptlet pipe](https://github.com/rpm-software-management/dnf5/blob/5.4.1.0/libdnf5/base/transaction.cpp#L1121)
and can return without finalization if pipe creation fails. Its CLI uses
[`dnf5.log`](https://github.com/rpm-software-management/dnf5/blob/5.4.1.0/dnf5/main.cpp#L96)
under the [configured log directory](https://dnf5.readthedocs.io/en/stable/dnf5.conf.5.html#logdir).

## Evidence contracts and sources

- [GNU timeout](https://www.gnu.org/software/coreutils/manual/html_node/timeout-invocation.html)
  defines exit 124 for a deadline, 125 for a timeout-tool failure, and 126 or 127
  for invocation failures. Exit 137 alone does not identify what received SIGKILL
  or prove an out-of-memory event. Guest receipts and cleanup evidence are needed
  in addition to the transport exit.
- [OpenSSH exit status](https://man.openbsd.org/ssh#EXIT_STATUS) returns the remote
  command status, or 255 for an SSH error. The runner therefore requires a guest
  completion receipt before accepting a product exit.
- [Podman exec exit status](https://docs.podman.io/en/latest/markdown/podman-exec.1.html#exit-status)
  uses 125 for Podman errors. The missing-container fixture on Fedora returns
  that status through OMG. The guest supervisor distinguishes it from a
  timeout-tool failure with the same number.
- [GitHub release assets](https://docs.github.com/en/rest/releases/assets#get-a-release-asset)
  expose a `digest` field. The Python installation row uses 3.12.14 from
  [PBS release 20260901](https://github.com/astral-sh/python-build-standalone/releases/tag/20260901),
  whose standard x86_64 GNU/Linux archive has digest
  `sha256:936c246dfdbbfa7cb22dd01814a21f582a892689fae96b06071a5e433baffa22`.
  This identifies the observed asset, not a guarantee that future assets have digests.
- [Sentry fingerprints](https://docs.sentry.io/platforms/javascript/guides/node/enriching-events/fingerprinting/)
  control issue grouping. Local `reporting.log` proves an attempted event ID and
  HTTP intake acceptance or failure. Indexed visibility requires looking up that
  event ID in Sentry. See the [reporter](../scripts/report-smoke-sentry.sh) for its input and payload limits.

These references define tool contracts. A passing OMG claim additionally needs
its frozen runner and inventory hashes, artifact checksum, guest identity,
selected row results, and completion receipt. A documentation citation is not
execution evidence.

## Filing issues (and the coming PRs) from a local run

`benchmark-qemu.sh` and `release-smoke.sh` attempt to file local failures
themselves and write `issue-filing.log`. A local pass does not close a hosted
issue. If that filing failed, inspect the log and dry-run the helper before
retrying. For QEMU, use `sentry-results.json` when present because it includes
inventory failures as well as the lifecycle result; `results.json` alone is
only the lifecycle row. Use a unique run URL so a repeat failure comments:

```bash
RUN_URL="local-$(hostname)-$(date -u +%Y%m%dT%H%M%SZ)"
./scripts/qa-file-issue.sh <run-dir>/sentry-results.json --run-url "$RUN_URL" --source qemu-matrix --failures-only --dry-run
./scripts/qa-file-issue.sh <run-dir>/sentry-results.json --run-url "$RUN_URL" --source qemu-matrix --failures-only
```

Notes:

- `--repo` defaults to your checkout's repo via `gh repo view`
  (forks file to the fork); override with `--repo owner/name`.
- Evidence dir defaults to the results file's directory; excerpts come
  from transcripts / `guest-check.log` / inventory row logs.
- Closing requires `--fixed-by-pr N` for a pushed pull request whose
  commit passed. The trusted reporter adds that flag when GitHub
  associates the passing commit with a pull request. A direct push does
  not close. See `docs/qa-loop.md`.
- Fingerprints are shared between local and CI runs (same `--source`
  names), so a CI nightly and your local run update the same issues
  instead of duplicating them.

## Opening fix PRs from [qa] issues (opt-in, drafts only)

Nothing opens PRs unless you run this. From a clean tree with your fix
committed on a branch:

```bash
./scripts/qa-open-pr.sh --issue 123 --branch fix/search-tree-arch --dry-run
./scripts/qa-open-pr.sh --issue 123 --branch fix/search-tree-arch
```

The script refuses non-`[qa]` issues, closed issues, dirty trees, and
unknown branches; then pushes the branch and opens a **draft** PR with
`Fixes #123` plus a verification checklist. Verify per the checklist,
promote from draft, and merge. The issue stays open until a passing run
of that pushed commit closes it. A local pass does not.

## Evidence map

- Release smoke: `<evidence-base>/run-*/<distro>-<case>/{transcript.txt,metadata.txt,probe.sh,result.json}`, aggregate `results.json`.
- QEMU: `<root>/run-*/{guest-check.log,guest/evidence/,inventory/{results.json,rows/*.log},metadata.txt,kvm-probe.log,results.json}`.
- Suites: `<root>/suite-*/results.json` aggregates per-distro runs.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `KVM device /dev/kvm is missing` | No KVM here; run on a KVM host. Never bypass with `OMG_QEMU_ALLOW_NO_KVM=1` outside tests. |
| `guest arch aarch64 needs a aarch64 host` | Cross-arch emulation refused by design; use an ARM host. |
| `no published aarch64-linux archives` | ARM legs need `--staged-dir` with arm64-native builds. |
| `no aarch64 cloud image pinned for arch` | Upstream publishes no ARM Arch image; arch is x86_64-only. |
| `container engine … not found` / `info failed` | Start Docker (or pass `--container-engine podman`). |
| `gh: Requires authentication` | `gh auth login`; filing and published downloads need it. |
| `Sentry reporting disabled` | Set `OMG_SMOKE_SENTRY_DSN` or ignore (results are unaffected). |
| `invalid identifier` inventory row | Bad TSV case id; fix the row — it fails loud, never executes. |

## First run-through checklist (feeds the error audit)

1. `--print-pins` + all fixture suites green (`test-release-smoke`,
   `test-qa-file-issue`, `test-qa-open-pr`, `test-qa-audit`).
2. Container smoke on your build, all four distros.
3. QEMU guests per distro with `--inventory-tiers hermetic,container --inventory-allow-mutations`.
4. Inspect each `issue-filing.log`. If local filing failed, dry-run a manual
   retry, review it, then file for real.
5. Summarize what failed for the audit — paste-ready, secrets scrubbed:

```bash
./scripts/qa-audit.sh ~/.cache/build-targets/omg-qemu-benchmark --tsv tests/cli_behavior_inventory.tsv
./scripts/qa-audit.sh target/release-smoke
```

The audit exits `0` for clean evidence, `1` for failing rows or invalid evidence,
and `2` for configuration errors or no discovered `results.json` files. An
existing empty evidence directory prints `No results.json files found.` and
exits `2`, so it cannot be mistaken for a successful audit.

Bring that output back: it is the input to the code/command audit —
no pending-row flips, no expectation edits, just errors.

## Why the timing limits, runners and defect rules are set this way

Every limit in this pipeline comes from a documented property of the software it
runs. This section lists the sources. Change a number only with a new source or
a new evidence run.

### The pipeline needs KVM, not an emulator

KVM is a virtualization system for Linux on Intel VT or AMD-V hardware
([KVM project](https://www.linux-kvm.org/page/Main_Page)). QEMU only uses it when
it is told to: `-machine accel=` selects an accelerator, and QEMU states that
"By default, `tcg` is used", which is a software emulator
([QEMU invocation manual](https://www.qemu.org/docs/master/system/invocation.html)).
A guest without the accelerator is far slower, so each lane records `accel=kvm`
in `metadata.txt` and a fallback is visible instead of silently slow.

Nested virtualization is not supported on GitHub-hosted runners. GitHub
documents that Linux runners are Azure virtual machines and that nested VMs are
"not officially supported ... no guarantees regarding stability, performance, or
compatibility"
([GitHub-hosted runners reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)).
QEMU lanes therefore run on self-hosted runners that own `/dev/kvm`, and a
health job checks the device before any guest starts.

### Guest timeouts are sized for slow disks, not for network waits

The Python case installs pip with `ensurepip`. CPython documents that this module
"does not access the internet" and that "all of the components needed to
bootstrap pip are included as internal parts of the package"
([ensurepip](https://docs.python.org/3/library/ensurepip.html)). Its runtime is
local CPU and disk work only, which on a cold, busy, emulated disk can take much
longer than on a laptop. The step's allowance and the run that set it are
recorded next to the probe in `scripts/qemu-inventory.sh`. The oracle still fails
the row when any attempt fails, so a crash cannot become a green retry.

The user-visible command timeout for the runtime install rows is three times the
row timeout, because those rows download official archives inside a fresh guest.

### A declared defect is never rewritten

A row whose per-distro target is `known-defect` is still executed. A failure is
recorded as `FAIL` and fails the lane; a pass is recorded as `PASS`. The inventory
runner and its tests pin that rule, because an expectation must never rewrite an
observation.

The Fedora `remove` failures have a documented cause. libdnf5 inserts a
transaction as `STARTED` when it begins, and only replaces that state from
`finish(OK|ERROR)`
([transaction.hpp](https://github.com/rpm-software-management/dnf5/blob/main/include/libdnf5/transaction/transaction.hpp):
`TransactionState { STARTED = 1, OK = 2, ERROR = 3 }`). dnf5 also notes that
`history redo` "is useful to finish interrupted transactions"
([dnf5 history](https://dnf5.readthedocs.io/en/stable/commands/history.8.html)).
A row that is still `STARTED` therefore means the run was interrupted, not
refused. OMG reports the recorded transaction id, status, action count and
command line so that state is readable from the lane log, and the remaining
Fedora defect is tracked in
[issue #626](https://github.com/omg-cli/omg/issues/626).

### Failures report how a process ended

Rust documents that `ExitStatus::code` "will return `None` if the process was
terminated by a signal", and that `ExitStatusExt::signal` reports that signal
([ExitStatus](https://doc.rust-lang.org/std/process/struct.ExitStatus.html)).
`Stdio::inherit` means a child's output is not captured by OMG
([Stdio](https://doc.rust-lang.org/std/process/struct.Stdio.html)). A killed
`dnf`, `apt` or `pacman` is therefore reported as signal termination instead of a
made-up exit code, and dnf failures carry the recorded history row as well.

## Where to go next

`doctor --turbo` runs in the container profile against a private copy of the
guest's exact executable. The row seeds `cap_net_bind_service=ep` on that copy,
requires the actual command to remove its `security.capability` xattr, and
checks unchanged executable bytes and unchanged original file state. It also
requires the matching cleanup result and explanation that no permanent binary
privileges are granted. A warning or zero exit without removal fails. An empty
capability set also fails: libcap distinguishes it from removal
([setcap](https://man7.org/linux/man-pages/man8/setcap.8.html),
[getcap](https://man7.org/linux/man-pages/man8/getcap.8.html)).
The private directory permits only its owner to access the copy; cleanup removes
it on normal completion or a failed row. Missing trusted tools or unavailable
capability setup produces BLOCKED. This row tests unattended cleanup, not the
attended confirmation dialog or interactive sudo credential caching.

- [QA issue loop](./qa-loop.md) explains when an issue opens or closes.
- [QEMU image review](./qemu-image-renewal.md) covers image provenance expiry.
- [Release readiness](./release-readiness.md) lists the publication gates.
