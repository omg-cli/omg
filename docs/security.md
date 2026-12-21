---
title: Security and evidence limits
sidebar_position: 20
description: Package verification, SBOM scope, audit logging, and export limitations
---

# Security model

**In plain words:** This page describes the checks OMG performs, which of them depend on your operating system, and what its reports do not prove.

> New to the terminal? Read [Getting started](./getting-started.md) and keep
> [the glossary](./glossary.md) open while you work.

OMG provides package verification, vulnerability reports, secret scanning, and local audit records. These controls do not prove that software is safe or that an organization meets a compliance framework. Capabilities depend on the compiled backend and the command path.

The evidence path has explicit boundaries at each step:

```mermaid
flowchart LR
    A[Package or runtime request] --> B[Backend-specific verification]
    B --> C[Policy and trust checks]
    C --> D[Mutation or download]
    D --> E[Local audit record]
    E --> F[Optional scan, SBOM, or attestation review]
    F --> G[Evidence for the operator]
    G -. does not prove .-> H[Software safety or compliance certification]
```

## Privileged state storage

Processes running as root use `/var/lib/omg` for data and daemon state, and `/var/cache/omg` for caches. Caller-supplied `OMG_DATA_DIR`, `OMG_DAEMON_DATA_DIR`, `OMG_CACHE_DIR`, home variables, and XDG variables do not select these privileged storage locations. Unprivileged paths and overrides are unchanged. These system directories must remain administrator-controlled; do not redirect them to user-writable storage.

History, usage files, locks, and AUR metadata stay owned by the process that writes them. OMG no longer transfers ownership through a pathname after publication.

Existing user files are neither moved nor rewritten. Read existing user history without sudo; `sudo omg history` reads entries in the separate root store. There is no automatic import of user-editable history into privileged storage. Operations recorded by an unprivileged parent can still appear in that parent's history, so the root store is not a complete machine audit trail. Root and user caches may need separate refreshes.

Licenses, clock high-water marks, snapshots, and audit files also use the effective-user data store. A user activation does not activate the root profile. Use `omg snapshot restore <id> --yes` without sudo for a user snapshot; package backends request elevation when needed. Explicit sudo selects the root snapshot store. Legacy root-profile files are also left untouched and require administrator review before migration.

Arch update parents retain official and AUR changes in the user's history even when an elevated child records official work separately. This keeps those changes available to unprivileged history and rollback.

This boundary does not authenticate all package metadata or replace the separate configuration and policy checks.

Report vulnerabilities privately using [SECURITY.md](../SECURITY.md).

## Vulnerability scanning

```bash
omg audit scan
omg audit scan --fail-on-findings # CI gate: nonzero when findings exist
```

OMG prefers the daemon so repeated scans can reuse its warm cache, but creates the selected
backend and scanner itself when the daemon is unavailable. Arch uses
Arch Linux Security Advisory data. Fedora uses native DNF advisories. Debian and Ubuntu
query OSV using their distribution release as the ecosystem. Missing findings are not
proof that a package is free of vulnerabilities. Do not treat one distribution's
advisories as coverage for another.

The scan prints an advisory link beneath a finding when its ID has a known
public record URL or the source supplies a usable HTTPS reference.

On Fedora systems with `python3-libdnf5` installed, OMG also looks for
advisories on security updates that change package architecture and on exact
proposed RPM builds. The lookup reuses the cache refreshed by DNF. These
matches are reported as possible, and incomplete coverage still requires
explicit acceptance before installation. If the bindings are unavailable,
the lookup reports the missing dependency and the native DNF results are
still included.

Reports separate advisory coverage from findings. Packages whose advisory applicability is unknown stay visible even when no published record matches. Current Arch installed-package metadata does not prove historical repository origin. An observed repository match is not installation provenance; tracker matches for an unproved origin are reported as possible matches. Possible matches retain their alerts and finding counts, but they are not automatic remediation targets. A legacy JSON report without coverage information is unreported, not a complete scan. Update the CLI and daemon together so they use the same IPC protocol. The CLI can perform a direct native audit when an older daemon cannot answer.

The default scan reports findings without failing solely because it found them. Use `--fail-on-findings` when a CI job must fail on any finding. This does not make its human-readable output a documented JSON alert interface. `omg audit fix --dry-run` previews available package updates on the Arch backend; an available update is not proof that every advisory is fixed.

## Check one package before installation

Run `omg audit check <ecosystem> <name> <version>` for a fresh OMG Security assessment. This sends only the specified package coordinates to the hosted advisory index. It does not install the package or upload a manifest.

```sh
omg audit check npm lodash 4.17.21
omg audit check crates.io serde 1.0.219 --json
omg audit check Fedora:44 curl 8.18.0-1.fc44
```

The command exits successfully only for an explicit `allow` with no findings and no coverage gaps. Warnings, rejections, incomplete assessments and transport failures exit nonzero. An allowed version has no known match in the queried index. It can still have undiscovered issues.

With `--json`, read `allowed`, `assessment.policy_verdict`, `assessment.gaps` and `assessment.findings`. Findings include fixed versions where available, CVE identifiers, exploitation flags and EPSS. A failed lookup may produce no JSON. Check the exit status before using the report in automation.

Use the exact ecosystem name, including a release where applicable, such as `PyPI`, `Go`, `Debian:12` or `Alpine:v3.20`. Arch package transactions use Arch advisories. The standalone lookup does not replace distro-specific transaction checks.

## Automatic checks during installs, updates and audits

OMG checks proposed package versions, developer tools, and managed runtimes before installation or activation. Managed npm, Cargo, Go, and Python tools include their resolved public-registry dependencies.

The same checks run when OMG updates those tools. You do not need to run `omg audit check` first. For supported registry queries, OMG also downloads up to 100 [recent package risks](https://security.getomg.dev/api/v1/packages/recent-risks?limit=100) and compares them locally. The request contains no package list. Only an exact ecosystem, package and version match from the last 24 hours can add a warning for corroborated behavior or a rejection for known malware. A missing version or an identity warning alone cannot trigger either outcome.

Arch uses the Arch advisory snapshot. Fedora uses DNF advisories and RPM identities. During transaction review and audits, OMG looks up the first 12 distinct CVE IDs in those findings at `security.getomg.dev`. It sends only the public CVE IDs. The lookups share a two-second deadline. A published record with a current, complete CISA Known Exploited Vulnerabilities match raises the review priority to critical. The report retains the provider's severity and whether the match was only possible.

Both supplemental lookups are best effort. Missing data cannot clear an existing finding or fill an advisory coverage gap. Audit results preserve OMG Security as the source of index findings and include links to matching CVEs. Upgrade and restart the daemon with the CLI for IPC protocol 9.

Fresh runtime reviews and OSV fallback findings also use the CVE summary lookup. Cached runtime activation retains confirmed matches without a network request. A package response must identify the local index and include a recent evaluation time before it can clear a package. When a batch reaches the result limit, OMG retries smaller groups and keeps findings even if a retry omits them.

For supported pnpm, Yarn Classic, modern Yarn, and Bun project commands through `omg run`, OMG runs a script-suppressed resolution, checks the resulting exact public versions through OMG-CVE, and runs a frozen install after review. Frozen commands can start with the existing lockfile. The resolver can update manifests and locks even if review later refuses activation. Yarn Classic can also write an unbuilt dependency tree. The Node-based pnpm and Yarn resolver phases require a Node runtime that supports its permission flags.

`omg audit scan` includes a separate project report from the selected lockfile. For binary `bun.lockb`, auditing uses an admitted OMG-managed Bun to render a temporary copy. That projection reports incomplete coverage because it omits some Bun metadata. A supported Bun install converts a binary-only lock to text with scripts disabled before reviewing it. OMG sends only public package names and versions. Registry overrides, private entries, unresolved workspace links, and unsupported manager flags can prevent reviewed activation. Arbitrary shell commands and user-defined scripts remain outside project lockfile admission.

For package and ecosystem screening, OMG queries the hosted OMG Advisories batch endpoint (`POST https://advisories.latham.cloud/v2/packages/assess/local`, up to 32 exact `{ ecosystem, name, version }` coordinates per batch, with `Cache-Control: no-cache` on admission checks) and falls back to OSV where needed. Each assessed coordinate receives a machine-readable `policy_verdict` enriched with documented zero-day exploitation evidence (`in_zero_day`), CISA KEV (`in_kev`), EUVD (`in_euvd`), and EPSS (`epss`):

| Verdict | Meaning | OMG install behavior |
| --- | --- | --- |
| `reject_malware` | Confirmed unbounded malware package | Refused in unattended mode; requires explicit risk review |
| `reject_exploited` | Confirmed documented zero-day or CISA KEV vulnerability | Refused in unattended mode; requires explicit risk review |
| `warn_vulnerable` | Matched vulnerability below a fixed version | Prompts with advisory IDs and links for explicit `accept <review-id>` |
| `warn_partial` | Incomplete version list or unresolved multi-branch range | Disclosed as Unknown/partial coverage; never silently treated as safe |
| `allow` | No matching advisory in the current index | Permitted if source, signature, and license policies also pass |

On Debian and Ubuntu, OMG checks the APT simulation against repository metadata and reviews exact source versions where the publisher can be established. Install local archives separately from repository targets. OMG simulates the staged archives again after review and stops if the plan changed. Local archive contents and the final apt-get resolution still have unknown coverage. Homebrew packages without established provenance also remain unknown.

When a review finds a disclosed vulnerability, OMG displays the affected version and advisory links. To proceed, the terminal owner must type the exact `accept <review-id>` response shown by the prompt. Missing coverage also requires explicit risk acceptance. Blank input, generic `--yes` and unattended execution do not accept either risk. Consent is checked again against the reviewed versions, artifacts, policy and caller before installation; it cannot bypass signature or integrity failures.

This covers operations performed through OMG. Public advisory feeds cannot establish the absence of undisclosed zero-days. EPSS scores help prioritize known CVEs; a low score does not prove safety. See the [v0.1.225 release notes](releases/v0.1.225.md) for historical backend-specific limits and upgrade requirements.

## Security grades

Policy grades are ordered `Risk`, `Community`, `Verified`, and `Locked`. Source classification treats official repository metadata as `Verified` and AUR or local packages as `Community`. A package name such as `glibc` does not confer a `Locked` grade.

`Locked` remains a policy enum value. The current source classifier does not establish SLSA Level 3 or assign that grade to core packages. A displayed grade is not an independent cryptographic receipt or a certification. Requiring `Locked` can reject ordinary official packages.

## Security policy

The local policy file is `policy.toml` beside the settings file shown by
`omg config path`. Inspect the active policy with the following command.

```bash
omg audit policy
```

The policy supports minimum grades, AUR restrictions, package bans, PGP requirements, and license allowlists. See [configuration](./configuration.md).

Advisory requirements are separate from source trust and the AUR build profile:

| `advisory_requirement` | Behavior |
| --- | --- |
| `optional` | Permit attended installation with unavailable advisory evidence after explicit Unknown-coverage consent. Source and license rules still apply. |
| `review` | Require advisory evidence for policy review. Validated review-cache reuse is permitted. |
| `fresh_snapshot` | Require one fresh Arch snapshot for the final prepared operation, after ALPM locking and dependency resolution. Recheck its age and the complete prepared identity before commit. |

When no policy file exists, OMG uses the built-in `optional` behavior. An existing policy file that omits the new field keeps evidence-required `review` behavior. Write `optional` explicitly to opt out of that requirement. Package bans, source restrictions and license rules still apply in every mode.

Arch install and upgrade transactions attempt an advisory lookup even in `optional` mode. Findings and Unknown coverage require an attended security review, including when the feed is unavailable. OMG shows the selected versions, coverage gaps, advisory IDs and available URLs, then asks you to type `accept` followed by the displayed review ID. Blank input, refusal, disconnection and timeout cancel installation. `--yes` does not answer this security prompt. Accepting disclosed advisory risk permits that exact transaction; it does not change the findings, establish missing coverage, or override source, license, package-ban, signature or archive-integrity checks. Changed versions, policy, invoking identity or archive bytes invalidate the review before commit. FreshSnapshot retains its separate exact-archive acknowledgement and requires assessed official packages.

Transaction consent also applies to prepared APT and DNF operations, Homebrew coverage gaps, managed npm/Cargo/Go/pip tools, and the 13 managed runtimes. Coverage varies by provider and exact package identity. DNF's installed-only advisory interface, unresolved local Debian dependencies and Homebrew's unfrozen transaction remain explicitly Unknown. No feed can establish that an undisclosed zero-day does not exist.

For a fresh Arch admission, declare which configured repositories use Arch Linux Security Tracker coordinates. For example, if these repository names have that meaning in your configuration:

```toml
# policy.toml in the resolved configuration directory
advisory_requirement = "fresh_snapshot"
arch_advisory_repositories = ["core", "extra", "multilib"]
```

This declaration supplies coordinate applicability. It does not authenticate an Arch publisher or replace package signature and archive verification. A custom repository does not acquire Arch coverage merely by sharing a package name. Fresh admission refuses a prepared repository or dependency outside the declared scope; an empty scope cannot silently admit repository packages as covered.

AUR and local archives remain outside that distribution feed's proven applicability. Fresh admission requires a bounded, attended confirmation owned by the privileged operation for the exact final archive batch. `--yes` and a parent-supplied approval flag cannot supply that confirmation. Consent permits the disclosed Unknown coverage; it never changes Unknown to assessed or verified. Decline, timeout, stale evidence or changed identities refuse before package commit. Fresh admission also refuses when another component already owns the cancellation signal handlers; it does not replace those handlers. The final check includes resolved dependencies and replacements, not only the names requested at the CLI.

The source's freshness window and published coverage still limit a fresh snapshot. It is not proof that every public CVE applies to every package, or that arbitrary AUR code is safe. The Cloudflare CVE baseline and AUR applicability mapping remain incomplete.


A populated legacy `[security]` section in `config.toml` fails both settings and default policy loading, including when `policy.toml` already exists. Manually reconcile its controls into top-level `policy.toml` keys and then remove the legacy section. Validate supported values instead of blindly copying them: `minimum_grade` accepts `Risk`, `Community`, `Verified`, and `Locked`. OMG leaves both files unchanged. An empty legacy section is accepted. Fresh installer configs use the current settings schema.

`omg audit licenses --check-policy` is available with the Arch backend. It evaluates the full installed-package license inventory against a configured allowlist and exits nonzero on violations, even when `--filter` limits displayed rows. Native Debian, Ubuntu, and Fedora inventories do not yet provide reliable license metadata for this command.

License reports preserve the original metadata and the strongest recognized advisory family. They also mark `unresolved_review` for unknown operands, malformed or bounded-out expressions, and every `WITH` exception because OMG does not resolve exception terms. `MIT AND LicenseRef-private` therefore keeps its permissive family and requires unresolved review. Audit JSON, CSV, table output, and enterprise inventories and exports retain that marker; summaries count unresolved packages or assignments separately from recognized categories. This is a bounded advisory classifier, not SPDX validation or a legal determination. SPDX distinguishes custom references and exception terms from license identifiers in [license expressions](https://spdx.github.io/spdx-spec/v2.3/SPDX-license-expressions/).

Explicit package policies are checked against ALPM's prepared transaction, including dependencies. Native APT, DNF, and Homebrew install and upgrade paths refuse explicit policies because a separate precheck cannot guarantee the final native transaction. Do not assume that a policy enforced on Arch is enforced identically elsewhere. A build with only the `debian-pure` indexing feature refuses live Debian package mutations; use an APT-backed build for those operations.

## Package and runtime verification

Official package verification follows the selected backend and its repository trust configuration. Native PGP verification is available in builds with the `pgp` feature. Signatures authenticate signed bytes under the selected trust policy; they do not inspect package behavior. Expired and future-dated signatures are rejected.

Runtime downloads trust their upstream publishers. Publisher-provided checksums detect corruption, but do not protect against compromise of both an archive and its checksum source. Not every provider follows the same verification path. See [runtime integrity](./runtimes.md).

AUR builds execute community-maintained code. Review PKGBUILDs, sources, and install hooks. Bubblewrap builds are offline by default. Enabling `[aur] allow_network = true` exposes reachable services to build code. Native builds are an explicit unsafe choice. See the [retained trust boundaries](../SECURITY.md#security-boundaries-and-retained-trust).

## Artifact signature verification

Despite its command name, `omg audit slsa` verifies a Sigstore artifact signature against a trusted identity. It does not verify SLSA build provenance or assign a SLSA level.

```bash
omg audit slsa ./package.pkg.tar.zst \
  --certificate-identity "$EXPECTED_SIGNER_IDENTITY" \
  --certificate-oidc-issuer "$EXPECTED_SIGNER_ISSUER"
```

Set `EXPECTED_SIGNER_IDENTITY` to the trusted publisher email or OIDC identity URI and `EXPECTED_SIGNER_ISSUER` to its trusted issuer URI. Obtain both independently from the artifact. Use an existing artifact path without parent-directory traversal.

The verifier hashes the artifact, queries Rekor, checks the entry's signed entry timestamp (SET) against a pinned log key, and handles supported `hashedrekord` signatures. A successful result requires a supported artifact signature, a trusted Fulcio certificate chain, and exact matches for the identity and OIDC issuer. It does not independently verify a Merkle inclusion proof or a log checkpoint.

Current limits:

- A verified `hashedrekord` result still has SLSA level `None`. It contains no build provenance.
- In-toto attestations are not verified by this engine.
- A Rekor index hit, unsigned local provenance JSON, or a bare public-key self-attestation is not accepted as trusted provenance.
- Pinned trust roots and log keys require deliberate updates. Entries signed under other keys can fail.
- The command does not establish SLSA Levels 1, 2, or 3 for any package category.

### Release attestations

The [release workflow](../.github/workflows/release.yml) separately uses GitHub Actions build-provenance attestations for OMG release archives and the generated dependency SBOM. The installer uses `gh attestation verify`, bound to the selected release tag and workflow. This is distinct from `omg audit slsa` and does not certify a SLSA build level.

## SBOM generation

Two different SBOMs are available.

The release workflow runs pinned `cargo-cyclonedx` against Cargo metadata with all features and targets, checks that `Cargo.lock` is unchanged, and publishes a CycloneDX JSON file on GitHub Releases. This is a dependency inventory for OMG's source configuration, not an inventory of packages installed on your machine or an exact per-binary dependency subset.

The local command emits an installed-package CycloneDX 1.5 JSON inventory:

```bash
omg audit sbom --output ./sbom.json
omg audit sbom --inventory-only --output ./offline-inventory.json
```

By default, the CLI includes vulnerability matching. In published v0.1.223, the command succeeds on Arch when inventory and advisory data are available. Debian and Ubuntu have inventory code but fail at the required vulnerability scan; Fedora has no system SBOM backend. The newer CLI supports Arch, Debian, Ubuntu, and Fedora when their inventory and advisory sources are available. It uses Arch advisories, DNF advisories on Fedora, and OSV on Debian and Ubuntu. macOS has no system SBOM backend. An inventory or advisory failure stops the default command instead of producing a partial success. `--inventory-only` skips advisory matching for an offline package inventory and marks that omission in the SBOM; an empty vulnerability list in that mode is not a clean scan.

The inventory contains package names, versions, descriptions when available, PURLs, available license metadata, and matched vulnerability findings. Fedora's native inventory does not currently supply descriptions or licenses. The generator compares installed identities before and after the scan and refuses a changed inventory. It does not resolve dependency edges or populate component file hashes. It is not an application dependency inventory, a complete supply-chain graph, or proof of regulatory compliance. An advisory fetch failure must not be read as a clean report.

The default location is `~/.local/share/omg/sbom/`. SBOM files are plaintext. The newer exporter writes owner-only files on Unix, including when replacing an existing permissive file. Restrict destination directories and inspect permissions before sharing reports.

## Secret scanning

```bash
omg audit secrets
omg audit secrets --path ./project
```

The scanner reports pattern matches, including supported credential formats and private-key markers. It can miss secrets and can report false positives. Critical findings cause a nonzero exit status. A clean scan does not establish that a repository contains no credentials. Revoke exposed credentials rather than only deleting their text.

## Audit logging

```bash
omg audit log
omg audit log --limit 50 --severity error
omg audit log --export ./audit.json
omg audit log --export ./audit.csv
omg audit verify
```

Screen output defaults to 20 entries. Export defaults to all entries unless `--limit` is supplied. Redirecting the screen display does not produce JSON. A `.csv` extension selects CSV; other extensions select JSON.

`omg audit verify` checks internal hash-chain consistency and refuses a collection marked incomplete. A log owner can rewrite entries and recompute hashes, truncate history, or remove an incompleteness marker. Successful verification proves neither authenticity nor completeness. Retain independent logs if you need evidence against the machine's administrator.

Unprivileged storage defaults to `~/.local/share/omg/audit/audit.jsonl`. Privileged Linux storage is `/var/lib/omg/audit/audit.jsonl`. A trusted legacy `/var/log/omg` collection is migrated atomically on first use. Migration refuses conflicting locations, untrusted permissions, or a cross-filesystem move. Preserve the old data and reconcile it while OMG is stopped; do not delete audit history to clear an error.

Privileged backend operations record attempts and outcomes synchronously. An interrupted operation may have no outcome. The daemon's separate best-effort queue can lose events and records an incompleteness marker when it detects that condition.

## Compliance exports

```bash
omg audit export --framework soc2 --output ./audit-evidence
```

Only `soc2` generates files on this command path. It exports up to 1,000 recent audit entries, a vulnerability scan, a system SBOM, and a policy snapshot. In published v0.1.223, the scan requires `omgd`, and Debian/Ubuntu export fails at the required SBOM scan. The newer main checkout can scan directly when the daemon is unavailable and supports more system SBOM backends. Every backend still needs available inventory and advisory data. `iso27001`, `fedramp`, `hipaa`, and `pci-dss` are accepted names but return an unimplemented error. A failed export may leave partial files.

`--period` is metadata, not a time-range filter. The separate `omg enterprise audit-export` command produces a generic inventory bundle, not framework-specific controls. See [enterprise limits](./enterprise.md).

Audit and enterprise evidence files are plaintext JSON or CSV. Private writers protect audit exports and the newer SBOM exporter with owner-only file permissions on Unix; permissions are not encryption, and a caller-selected directory may still be accessible to others. Restrict the destination directory, inspect every file, and encrypt externally before transport when required. Reports can disclose package inventory, paths, and activity.

OMG does not implement HIPAA controls or certify SOC 2, ISO 27001, FedRAMP, PCI DSS, or HIPAA compliance.

## Privacy and telemetry

Installer telemetry requires consent and defaults to no. Pass `OMG_NO_TELEMETRY=1` to the shell executing the installer to disable it. Runtime telemetry is opt-in and can be disabled with:

```bash
omg config set telemetry.enabled false
omg config get telemetry.enabled
```

`OMG_TELEMETRY=0` and `OMG_DISABLE_TELEMETRY=1` also disable runtime collection. When enabled, runtime telemetry includes canonical command names, timing, success status, backend, session data, and a hashed machine identifier. It does not send positional arguments or raw command output through the documented telemetry path. This does not prevent package, advisory, dashboard, or download services from receiving requests needed by their features.

Queued events are stored in the user's data directory. The final best-effort network flush can add up to its five-second request timeout. Review [telemetry implementation](../src/core/telemetry.rs) and [client](../src/core/telemetry_client.rs) for the exact collection path.

## See also

- [Enterprise reports](./enterprise.md).
- [CLI reference](./cli.md).
- [Configuration](./configuration.md).
- [Security reporting and trust boundaries](../SECURITY.md).
