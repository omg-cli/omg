import { z } from "zod";
import { expect, test } from "bun:test";
import { evaluateAdvisoryRow } from "../src/local-assessment";
import { handle } from "../src/service";
import { Store, type Sql } from "../src/storage";
import {
    EXACT_ECOSYSTEMS,
    PREFIX_ECOSYSTEMS,
    baseEcosystem,
    compareApk,
    compareDpkg,
    compareRpm,
} from "../src/version-compare";

const NOW = "2026-12-01T12:00:00.000Z";

test("version-specific malware advisories do not falsely flag unrelated clean versions", () => {
    const verdict = evaluateAdvisoryRow(
        { ecosystem: "npm", base: "npm", name: "react", version: "18.3.1" },
        {
            id: "MAL-2024-2929",
            ecosystem: "npm",
            package_name: "react",
            is_malware: true,
            summary: "Malicious code in react (npm)",
            severity: "CRITICAL",
            aliases: [],
            fixed_versions: [],
            modified_at: NOW,
            epss: null,
            epss_percentile: null,
            in_kev: false,
            in_euvd: false,
            affected_meta: { ranges: [], versions_count: 2 },
        },
    );

    expect(verdict).toEqual({ matched: false, unresolved: true, reason: null });
});

test("rpm version comparison honors epochs, tilde pre-releases, caret post-releases, and RHEL/Fedora dist tags", () => {
    expect(compareRpm("7.76.1-26.el9_3.1", "7.76.1-26.el9_3.2")).toBe(-1);
    expect(compareRpm("7.76.1-26.el9_3.2", "7.76.1-26.el9_3.2")).toBe(0);
    expect(compareRpm("1:1.0-1.fc41", "2.0-1.fc41")).toBe(1);
    expect(compareRpm("1.0~rc1-1.el9", "1.0-1.el9")).toBe(-1);
    expect(compareRpm("1.0-1.el9", "1.0^20261130git-1.el9")).toBe(-1);
});

test("dpkg version comparison honors Debian/Ubuntu backports, epochs, and tilde pre-releases", () => {
    // Audit backport control: curl CVE-2023-38545
    expect(compareDpkg("7.88.1-10+deb12u3", "7.88.1-10+deb12u4")).toBe(-1);
    expect(compareDpkg("7.88.1-10+deb12u4", "7.88.1-10+deb12u4")).toBe(0);
    expect(compareDpkg("7.88.1-10+deb12u5", "7.88.1-10+deb12u4")).toBe(1);

    expect(compareDpkg("7.81.0-1ubuntu1.13", "7.81.0-1ubuntu1.14")).toBe(-1);
    expect(compareDpkg("7.81.0-1ubuntu1.14", "7.81.0-1ubuntu1.14")).toBe(0);

    // Epoch and tilde rules
    expect(compareDpkg("1:1.0-1", "2.0-1")).toBe(1);
    expect(compareDpkg("1.0~rc1-1", "1.0-1")).toBe(-1);
    expect(compareDpkg("1.0~beta1", "1.0~rc1")).toBe(-1);
});

test("apk version comparison honors Alpine pkgrel and pre-release suffixes", () => {
    expect(compareApk("3.1.4-r1", "3.1.4-r2")).toBe(-1);
    expect(compareApk("3.1.4-r2", "3.1.4-r2")).toBe(0);
    expect(compareApk("3.1.4_rc1-r0", "3.1.4-r0")).toBe(-1);
    expect(compareApk("3.1.4-r0", "3.1.4_p1-r0")).toBe(-1);
    expect(compareApk("1.1.1t-r0", "1.1.1u-r0")).toBe(-1);
});

test("POST /v2/packages/assess/local evaluates distros, ecosystems, and malware locally with zero upstream HTTP calls", async () => {
    let sqlQueries = 0;

    const rows = [
        {
            id: "DSA-5514-1",
            ecosystem: "Debian:12",
            package_name: "curl",
            is_malware: false,
            summary: "Heap buffer overflow in SOCKS5 proxy handshake",
            severity: "HIGH",
            aliases: ["CVE-2023-38545"],
            fixed_versions: ["7.88.1-10+deb12u4"],
            modified_at: NOW,
            epss: 0.42,
            epss_percentile: 0.97,
            in_kev: false,
            in_euvd: true,
        },
        {
            id: "USN-6427-1",
            ecosystem: "Ubuntu:22.04:LTS",
            package_name: "curl",
            is_malware: false,
            summary: "curl vulnerability",
            severity: "HIGH",
            aliases: ["CVE-2023-38545"],
            fixed_versions: ["7.81.0-1ubuntu1.14"],
            modified_at: NOW,
            epss: 0.42,
            epss_percentile: 0.97,
            in_kev: false,
            in_euvd: true,
        },
        {
            id: "CVE-2026-10001",
            ecosystem: "Alpine:v3.20",
            package_name: "openssl",
            is_malware: false,
            summary: "TLS parser flaw",
            severity: "HIGH",
            aliases: [],
            fixed_versions: ["3.3.2-r1"],
            modified_at: NOW,
            epss: 0.15,
            epss_percentile: 0.85,
            in_kev: false,
            in_euvd: false,
        },
        {
            id: "MAL-2026-9001",
            ecosystem: "npm",
            package_name: "evil-helper",
            is_malware: true,
            summary: "Malicious install script exfiltrates credentials",
            severity: "CRITICAL",
            aliases: [],
            fixed_versions: [],
            modified_at: NOW,
            epss: null,
            epss_percentile: null,
            in_kev: false,
            in_euvd: false,
        },
        {
            id: "GO-2026-4400",
            ecosystem: "Go",
            package_name: "golang.org/x/net",
            is_malware: false,
            summary: "HTTP/2 header handling issue",
            severity: "MEDIUM",
            aliases: ["CVE-2026-4400"],
            fixed_versions: ["v0.33.0"],
            modified_at: NOW,
            epss: 0.08,
            epss_percentile: 0.72,
            in_kev: true,
            in_euvd: false,
        },
    ];

    const sql: Sql = {
        first: async () => { throw new Error("unexpected first()"); },
        all: async <T>(statement: string) => {
            expect(statement).toMatch(/WITH combined AS \(/);
            sqlQueries += 1;

            // SAFETY: Only the local advisory query can use this typed fixture.
            return rows as T[];
        },
        batch: async () => { throw new Error("unexpected batch()"); },
    };

    const store = new Store(sql, {
        get: async () => { throw new Error("unexpected R2 read"); },
        put: async () => { throw new Error("unexpected R2 write"); },
    });

    const neverFetch = async () => {
        throw new Error("local assessment must not make live upstream HTTP calls");
    };

    const response = await handle(
        new Request("https://advisories.example/v2/packages/assess/local", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                packages: [
                    { ecosystem: "Debian:12", name: "curl", version: "7.88.1-10+deb12u3" },
                    { ecosystem: "Debian:12", name: "curl", version: "7.88.1-10+deb12u4" },
                    { ecosystem: "Ubuntu:22.04:LTS", name: "curl", version: "7.81.0-1ubuntu1.13" },
                    { ecosystem: "Ubuntu:22.04:LTS", name: "curl", version: "7.81.0-1ubuntu1.14" },
                    { ecosystem: "Alpine:v3.20", name: "openssl", version: "3.3.2-r0" },
                    { ecosystem: "Alpine:v3.20", name: "openssl", version: "3.3.2-r1" },
                    { ecosystem: "npm", name: "evil-helper", version: "1.0.0" },
                    { ecosystem: "Go", name: "golang.org/x/net", version: "v0.32.0" },
                    { ecosystem: "Go", name: "golang.org/x/net", version: "v0.33.0" },
                ],
            }),
        }),
        store,
        undefined,
        NOW,
        neverFetch,
    );

    expect(response.status).toBe(200);
    expect(sqlQueries).toBe(1);

    const responseSchema = z.object({
        mode: z.literal("local_index"),
        results: z.array(z.object({
            package: z.object({ ecosystem: z.string(), name: z.string(), version: z.string() }),
            status: z.enum(["matched", "no_match", "partial"]),
            findings: z.array(z.object({
                id: z.string(), kind: z.enum(["malware", "vulnerability"]), in_kev: z.boolean(), match_reason: z.string(),
            })),
        })),
    });

    const body = responseSchema.parse(await response.json());

    expect(body.mode).toBe("local_index");
    expect(body.results.map(r => r.status)).toEqual([
        "matched", // Debian Bookworm curl u3
        "no_match", // Debian Bookworm curl u4 (fixed)
        "matched", // Ubuntu Jammy curl 1.13
        "no_match", // Ubuntu Jammy curl 1.14 (fixed)
        "matched", // Alpine openssl r0
        "no_match", // Alpine openssl r1 (fixed)
        "matched", // npm malware
        "matched", // Go x/net v0.32.0
        "no_match", // Go x/net v0.33.0 (fixed)
    ]);
    expect(body.results[6]?.findings[0]).toMatchObject({
        id: "MAL-2026-9001",
        kind: "malware",
        match_reason: "malware_package",
    });
    expect(body.results[7]?.findings[0]).toMatchObject({
        id: "GO-2026-4400",
        in_kev: true,
        match_reason: "below_fixed_version",
    });
});

test("OSV interval evaluation honors introduced lower bounds and reintroductions", () => {
    const baseRow = {
        id: "GHSA-interval-1",
        ecosystem: "npm",
        package_name: "demo",
        is_malware: false,
        summary: "Bounded interval vulnerability",
        severity: "HIGH",
        aliases: [],
        fixed_versions: ["3.0.0"],
        modified_at: NOW,
        epss: null,
        epss_percentile: null,
        in_kev: false,
        in_euvd: false,
        affected_meta: [
            {
                ranges: [
                    {
                        type: "SEMVER",
                        events: [{ introduced: "2.0.0" }, { fixed: "3.0.0" }],
                    },
                ],
            },
        ],
    };

    expect(
        evaluateAdvisoryRow({ ecosystem: "npm", base: "npm", name: "demo", version: "1.0.0" }, baseRow),
    ).toEqual({ matched: false, unresolved: false, reason: null });

    expect(
        evaluateAdvisoryRow({ ecosystem: "npm", base: "npm", name: "demo", version: "2.5.0" }, baseRow),
    ).toEqual({ matched: true, unresolved: false, reason: "below_fixed_version" });

    expect(
        evaluateAdvisoryRow({ ecosystem: "npm", base: "npm", name: "demo", version: "3.0.0" }, baseRow),
    ).toEqual({ matched: false, unresolved: false, reason: null });

    const reintroducedRow = {
        ...baseRow,
        id: "GHSA-reintro-1",
        fixed_versions: ["2.0.0"],
        affected_meta: [
            {
                ranges: [
                    {
                        type: "SEMVER",
                        events: [{ introduced: "0" }, { fixed: "2.0.0" }, { introduced: "3.0.0" }],
                    },
                ],
            },
        ],
    };

    expect(
        evaluateAdvisoryRow({ ecosystem: "npm", base: "npm", name: "demo", version: "2.5.0" }, reintroducedRow),
    ).toEqual({ matched: false, unresolved: false, reason: null });

    expect(
        evaluateAdvisoryRow({ ecosystem: "npm", base: "npm", name: "demo", version: "4.0.0" }, reintroducedRow),
    ).toEqual({ matched: true, unresolved: false, reason: "unfixed_advisory" });
});

test("crowded batch isolates truncated candidates and marks per-package truncation partial", async () => {
    const allRows = [
        ...Array.from({ length: 513 }, (_, idx) => ({
            id: `GHSA-crowd-${idx}`,
            ecosystem: "npm",
            package_name: "pkg-a",
            is_malware: false,
            summary: "Crowded advisory",
            severity: "LOW",
            aliases: [],
            fixed_versions: ["0.1.0"],
            modified_at: NOW,
            epss: null,
            epss_percentile: null,
            in_kev: false,
            in_euvd: false,
        })),
        {
            id: "GHSA-target-b",
            ecosystem: "npm",
            package_name: "pkg-b",
            is_malware: false,
            summary: "Real vulnerability on B",
            severity: "HIGH",
            aliases: [],
            fixed_versions: ["2.0.0"],
            modified_at: NOW,
            epss: null,
            epss_percentile: null,
            in_kev: false,
            in_euvd: false,
        },
    ];

    const sql: Sql = {
        dialect: "postgres",
        first: async () => null,
        batch: async () => {},
        all: async <T>(query: string, values: (string | number | null)[] = []) => {
            const limitMatch = /LIMIT\s+(\d+)\s*$/i.exec(query.trim());
            const limit = limitMatch ? Number(limitMatch[1]) : 512;
            const pairCount = values.length / 6;
            const wanted = new Set<string>();

            for (let i = 0; i < pairCount * 2; i += 2) {
                wanted.add(`${values[i]}\0${values[i + 1]}`);
            }

            const matched = allRows
                .filter(row => wanted.has(`${row.ecosystem.toLowerCase()}\0${row.package_name.toLowerCase()}`))
                .slice(0, limit);

            // SAFETY: Test SQL stand-in returns the exact IndexedAdvisoryRow shape requested by queryAdvisoryRows.
            return matched as T[];
        },
    };

    const { evaluateLocalPackages } = await import("../src/local-assessment");

    const batchResults = await evaluateLocalPackages(
        sql,
        [
            { ecosystem: "npm", base: "npm", name: "pkg-a", version: "1.0.0" },
            { ecosystem: "npm", base: "npm", name: "pkg-b", version: "1.0.0" },
        ],
        NOW,
    );

    const singleB = await evaluateLocalPackages(
        sql,
        [{ ecosystem: "npm", base: "npm", name: "pkg-b", version: "1.0.0" }],
        NOW,
    );

    expect(batchResults[0]?.status).toBe("partial");
    expect(batchResults[0]?.policy_verdict).toBe("warn_partial");
    expect(batchResults[0]?.gaps).toContain("candidate_set_truncated");

    expect(batchResults[1]).toEqual(singleB[0]);
    expect(batchResults[1]?.status).toBe("matched");
    expect(batchResults[1]?.policy_verdict).toBe("warn_vulnerable");
    expect(batchResults[1]?.findings).toHaveLength(1);
});

test("D1 backend explicitly rejects postgres-only routes with HTTP 501", async () => {
    const d1BackedSql: Sql = {
        dialect: "d1",
        first: async () => null,
        all: async () => [],
        batch: async () => {},
    };

    const store = new Store(d1BackedSql, { put: async () => {}, get: async () => null });

    const localRes = await handle(
        new Request("https://advisories.omg.local/v2/packages/assess/local", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ packages: [{ ecosystem: "npm", name: "lodash", version: "4.17.20" }] }),
        }),
        store,
        undefined,
        NOW,
    );

    expect(localRes.status).toBe(501);

    const eolRes = await handle(
        new Request("https://advisories.omg.local/v1/eol/nodejs", { method: "GET" }),
        store,
        undefined,
        NOW,
    );

    expect(eolRes.status).toBe(501);
});

test("PyPI local assessment canonicalizes punctuation across SQL joins, dedup order, and result keys", async () => {
    let seenSql = "";
    let seenValues: readonly (string | number | null)[] = [];

    const sql: Sql = {
        dialect: "postgres",
        first: async () => null,
        all: async <T>(statement: string, values: (string | number | null)[] = []) => {
            seenSql = statement;
            seenValues = values;

            const rows = [
                {
                    id: "GHSA-pypi-1234",
                    ecosystem: "PyPI",
                    package_name: "my_legacy_pkg",
                    is_malware: false,
                    summary: "Legacy underscored PyPI row",
                    severity: "HIGH",
                    aliases: [],
                    fixed_versions: ["2.0.0"],
                    modified_at: NOW,
                    epss: null,
                    epss_percentile: null,
                    in_kev: false,
                    in_euvd: false,
                },
            ];

            // SAFETY: Test stub returning the single local-assessment query shape.
            return rows as T[];
        },
        batch: async () => {},
    };

    const { evaluateLocalPackages } = await import("../src/local-assessment");

    const results = await evaluateLocalPackages(
        sql,
        [{ ecosystem: "PyPI", base: "PyPI", name: "My-Legacy.Pkg", version: "1.0.0" }],
        NOW,
    );

    expect(seenValues).toEqual(["pypi", "my-legacy-pkg", "pypi", "my-legacy-pkg", "pypi", "my-legacy-pkg"]);
    expect(seenSql).toContain("regexp_replace(lower(a.package_name), '[-_.]+', '-', 'g')");
    expect(seenSql).toContain("modified_at DESC NULLS LAST,\n                 (summary IS NOT NULL) DESC");
    expect(results[0]?.status).toBe("matched");
    expect(results[0]?.findings.map((finding) => finding.id)).toEqual(["GHSA-pypi-1234"]);
});

test("supported ecosystem catalog matches shared exact and prefixed distro list", () => {
    for (const exact of EXACT_ECOSYSTEMS) {
        expect(baseEcosystem(exact)).toBe(exact);
    }

    for (const prefix of PREFIX_ECOSYSTEMS) {
        expect(baseEcosystem(prefix)).toBe(prefix);
        expect(baseEcosystem(`${prefix}:12`)).toBe(prefix);
    }

    expect(EXACT_ECOSYSTEMS).toContain("PyPI");
    expect(PREFIX_ECOSYSTEMS).toContain("openSUSE");
});
