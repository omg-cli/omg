import { describe, expect, test } from "bun:test";
import { buildReconciliationBatch, extractAdvisory, extractRows, parseArgs } from "../scripts/backfill-osv";
import { evaluateAdvisoryRow } from "../src/local-assessment";

describe("backfill-osv CLI argument parsing", () => {
    test("rejects --limit missing its value before --dry-run instead of disabling dry-run", () => {
        expect(() => parseArgs(["--ecosystem", "npm", "--limit", "--dry-run"])).toThrow(/Invalid --limit/);
    });

    test("rejects unknown flags and non-positive limits", () => {
        expect(() => parseArgs(["--ecosystem", "npm", "--bogus"])).toThrow(/Unknown argument/);
        expect(() => parseArgs(["--ecosystem", "npm", "--limit", "0"])).toThrow(/Invalid --limit/);
        expect(() => parseArgs(["--ecosystem", "npm", "--limit", "-5"])).toThrow(/Invalid --limit/);
        expect(() => parseArgs(["--ecosystem", "npm", "--limit", "abc"])).toThrow(/Invalid --limit/);
        expect(() => parseArgs(["--ecosystem", "--dry-run"])).toThrow(/Missing value for --ecosystem/);
    });

    test("accepts valid ecosystem, limit, and dry-run flags", () => {
        expect(parseArgs(["--ecosystem", "npm", "--limit", "25", "--dry-run"])).toEqual({
            ecosystem: "npm",
            limit: 25,
            dryRun: true,
        });
    });
});

describe("backfill-osv to local-assessment contract", () => {
    test("imported explicit malware version list matches only listed versions", () => {
        const rows = extractRows({
            id: "MAL-2026-4242",
            summary: "Malicious version 2.0.0 only",
            aliases: [],
            database_specific: { severity: "CRITICAL" },
            modified: "2026-12-01T00:00:00Z",
            published: "2026-12-01T00:00:00Z",
            affected: [
                {
                    package: { ecosystem: "npm", name: "demo-pkg" },
                    versions: ["2.0.0"],
                },
            ],
        });

        expect(rows).toHaveLength(1);
        const imported = rows[0]!;

        const indexedRow = {
            id: imported.id,
            ecosystem: imported.ecosystem,
            package_name: imported.package_name,
            is_malware: imported.is_malware,
            summary: imported.summary,
            severity: imported.severity,
            aliases: imported.aliases,
            fixed_versions: imported.fixed_versions,
            modified_at: imported.modified_at,
            epss: null,
            epss_percentile: null,
            in_kev: false,
            in_euvd: false,
            affected_meta: imported.affected_json,
        };

        expect(
            evaluateAdvisoryRow({ ecosystem: "npm", base: "npm", name: "demo-pkg", version: "1.0.0" }, indexedRow),
        ).toEqual({ matched: false, unresolved: false, reason: null });

        expect(
            evaluateAdvisoryRow({ ecosystem: "npm", base: "npm", name: "demo-pkg", version: "2.0.0" }, indexedRow),
        ).toEqual({ matched: true, unresolved: false, reason: "malware_package" });
    });

    test("canonicalizes PyPI package punctuation at index time and merges equivalent spellings", () => {
        const rows = extractRows({
            id: "GHSA-pypi-norm-1",
            summary: "PyPI normalization test",
            aliases: [],
            database_specific: { severity: "HIGH" },
            modified: "2026-12-01T00:00:00Z",
            published: "2026-12-01T00:00:00Z",
            affected: [
                {
                    package: { ecosystem: "PyPI", name: "My_Sample.Pkg" },
                    ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "1.2.0" }] }],
                },
                {
                    package: { ecosystem: "PyPI", name: "my-sample-pkg" },
                    versions: ["1.1.0"],
                },
            ],
        });

        expect(rows).toHaveLength(1);
        expect(rows[0]?.package_name).toBe("my-sample-pkg");
        expect(rows[0]?.fixed_versions).toEqual(["1.2.0"]);
        expect(rows[0]?.affected_json).toHaveLength(2);
    });

    test("tracks withdrawn advisories and active package sets for transactional reconciliation", () => {
        const withdrawn = extractAdvisory({
            id: "GHSA-withdrawn-1",
            withdrawn: "2026-12-02T00:00:00Z",
            summary: "Withdrawn",
            aliases: [],
            database_specific: null,
            modified: "2026-12-02T00:00:00Z",
            published: "2026-12-01T00:00:00Z",
            affected: [{ package: { ecosystem: "npm", name: "stale-pkg" } }],
        });

        const updated = extractAdvisory({
            id: "GHSA-updated-1",
            summary: "Corrected package list",
            aliases: [],
            database_specific: { severity: "MEDIUM" },
            modified: "2026-12-02T00:00:00Z",
            published: "2026-12-01T00:00:00Z",
            affected: [{ package: { ecosystem: "PyPI", name: "kept_pkg" } }],
        });

        expect(withdrawn).toEqual({
            id: "GHSA-withdrawn-1",
            modified_at: "2026-12-02T00:00:00Z",
            withdrawn: true,
            rows: [],
        });

        const batch = buildReconciliationBatch([withdrawn!, updated!]);
        expect(batch.withdrawn).toEqual([{ id: "GHSA-withdrawn-1", modified_at: "2026-12-02T00:00:00Z" }]);
        expect(batch.rows).toHaveLength(1);
        expect(batch.active).toEqual([
            {
                id: "GHSA-updated-1",
                modified_at: "2026-12-02T00:00:00Z",
                packages: [{ ecosystem: "pypi", package_name: "kept-pkg" }],
            },
        ]);
    });
});
