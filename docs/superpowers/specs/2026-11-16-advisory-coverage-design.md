# Package and runtime advisory coverage

Security coverage spans system packages, managed runtimes, and their dependencies. No public feed discovers every undisclosed zero-day; a missing CVE is unavailable evidence, not safety.

## Product and legal constraints

- **Data sources:** CVEProject for CVE records, distro providers (Arch, etc.) for package applicability, CISA KEV for cataloged exploitation, Node Security WG / PSF OSV / Go vuln DB for runtimes. Keep original R2 data private; no arbitrary URL proxy, inventory upload, personal telemetry, automatic runtime switch, or unattended package removal.
- **EPSS:** Optional prioritization only, never an applicability or admission decision. Confirmed exploitation (KEV) outranks low EPSS probability. Use FIRST's daily CSV for bulk sync rather than per-record API queries.
- **Zero Wire:** Treat RSS as contextual intelligence, not an exhaustive matcher. Radar API data is CC BY-NC 4.0 and RSS redistribution permission is unverified; retain source links only, never copied briefing content in public output.
- **Cloudflare spend:** No deployment, new paid resource, or full-corpus enrichment until account quota/credit coverage is verified.
- **Explicit risk consent:** Disclosed advisory risk warns and requires explicit scoped consent (default No; generic `--yes` never accepts; no persistent accept-all setting or env-var bypass). Accepting risk preserves its severity, applicability, and Unknown/partial coverage and never lowers source/license/signature/integrity checks. See [implementation plan](../plans/2026-11-16-advisory-risk-consent.md).

## Owning executable contracts

- Recent 30-day cursor pagination, conditional caching (max 60s, ETag/304, `/v1/status` `no-store`): [services/advisories/test/recent.test.ts](../../../services/advisories/test/recent.test.ts), [services/advisories/test/cache-worker.test.ts](../../../services/advisories/test/cache-worker.test.ts)
- EPSS and runtime Worker behavior: [services/advisories/test/epss.test.ts](../../../services/advisories/test/epss.test.ts), [services/advisories/test/runtime-worker.test.ts](../../../services/advisories/test/runtime-worker.test.ts)
- Original November 2026 plans: [npm admission](https://github.com/omg-cli/omg/blob/62b728c00cf3124ab7f2c57f1795183285c3d0ad/docs/superpowers/plans/2026-11-16-npm-advisory-admission.md), [CVE release verification](https://github.com/omg-cli/omg/blob/62b728c00cf3124ab7f2c57f1795183285c3d0ad/docs/superpowers/plans/2026-11-16-cve-release-completion.md), [grant readiness](https://github.com/omg-cli/omg/blob/9504b918bb05be1e15769f594d92dcb0812a7b06/docs/superpowers/plans/2026-11-16-grant-readiness-release.md)
