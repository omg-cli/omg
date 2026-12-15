import { z } from "zod";
import { boundedBody, object, string, type Json } from "./domain";
import type { PackageAdvisory } from "./package-advisories";
import type { Sql } from "./storage";
import {
    baseEcosystem,
    canonicalPackageName,
    compareEcosystemVersion,
    validEcosystemVersion,
    type SupportedEcosystem,
} from "./version-compare";

export const LOCAL_ASSESSMENT_PATH = "/v2/packages/assess/local";

const MAX_LOCAL_PACKAGES = 32;

const LOCAL_ASSESSMENT_ROW_LIMIT = 512;

const MAX_NAME = 214;

export type LocalCoordinate = {
    ecosystem: string;
    base: SupportedEcosystem;
    name: string;
    version: string;
};

export type OsvAffectedEntryInput = {
    readonly versions?: readonly string[];
    readonly ranges?: readonly {
        readonly type?: string;
        readonly events?: readonly {
            readonly introduced?: string;
            readonly fixed?: string;
            readonly last_affected?: string;
            readonly limit?: string;
        }[];
    }[];
};

type AffectedMetaInput =
    | readonly OsvAffectedEntryInput[]
    | { readonly versions_count?: number; readonly ranges?: readonly Json[] }
    | { readonly range?: string }
    | Json
    | null
    | undefined;

type IndexedAdvisoryRow = PackageAdvisory & {
    in_zero_day?: boolean;
    affected_meta?: AffectedMetaInput;
};

export type PolicyVerdict =
    | "reject_malware"
    | "reject_exploited"
    | "warn_vulnerable"
    | "warn_partial"
    | "allow";

export type LocalFinding = {
    id: string;
    kind: "malware" | "vulnerability";
    summary: string | null;
    severity: string | null;
    aliases: string[];
    fixed_versions: string[];
    modified_at: string | null;
    epss: number | null;
    epss_percentile: number | null;
    in_kev: boolean;
    in_euvd: boolean;
    in_zero_day: boolean;
    url: string;
    match_reason: "malware_package" | "below_fixed_version" | "unfixed_advisory";
};

export type LocalAssessmentResult = {
    package: { ecosystem: string; name: string; version: string };
    status: "matched" | "no_match" | "partial";
    policy_verdict: PolicyVerdict;
    findings: LocalFinding[];
    gaps: string[];
    source: {
        mode: "local_index";
        evaluated_at: string;
    };
};

function canonicalRowKey(ecosystem: string, name: string): string {
    return `${ecosystem.trim().toLowerCase()}\0${canonicalPackageName(ecosystem, name)}`;
}

export function parseLocalCoordinate(row: ReturnType<typeof object>): LocalCoordinate {
    const ecosystem = string(row.ecosystem).trim();
    const name = string(row.name).trim();
    const version = string(row.version).trim();
    const base = baseEcosystem(ecosystem);

    if (!base || Object.keys(row).length !== 3) {
        throw new Error("invalid package ecosystem or fields");
    }

    if (!name || name.length > MAX_NAME || /\s/.test(name)) {
        throw new Error("invalid package name");
    }

    if (!validEcosystemVersion(base, version)) {
        throw new Error("invalid package version");
    }

    return { ecosystem, base, name, version };
}

const legacyMalwareScope = z.object({
    versions_count: z.number().catch(0),
    ranges: z.array(z.unknown()).catch([]),
});

const osvEventSchema = z.object({
    introduced: z.string().optional(),
    fixed: z.string().optional(),
    last_affected: z.string().optional(),
    limit: z.string().optional(),
});

const osvRangeSchema = z.object({
    type: z.string().optional(),
    events: z.array(osvEventSchema).optional(),
});

const osvAffectedEntrySchema = z.object({
    versions: z.array(z.string()).optional(),
    ranges: z.array(osvRangeSchema).optional(),
});

const osvAffectedArraySchema = z.array(osvAffectedEntrySchema);

interface ParsedAffectedScope {
    readonly hasExplicitVersions: boolean;
    readonly versions: readonly string[];
    readonly ranges: readonly z.infer<typeof osvRangeSchema>[];
    readonly legacyUnknownExplicitVersions: boolean;
}

function parseAffectedScope(meta: AffectedMetaInput): ParsedAffectedScope | null {
    if (meta === undefined || meta === null) return null;

    if (Array.isArray(meta)) {
        const parsed = osvAffectedArraySchema.safeParse(meta);

        if (!parsed.success) return null;
        const versions: string[] = [];
        const ranges: z.infer<typeof osvRangeSchema>[] = [];

        for (const item of parsed.data) {
            if (item.versions?.length) versions.push(...item.versions);

            if (item.ranges?.length) ranges.push(...item.ranges);
        }

        return {
            hasExplicitVersions: versions.length > 0,
            versions,
            ranges,
            legacyUnknownExplicitVersions: false,
        };
    }

    const legacy = legacyMalwareScope.safeParse(meta);

    if (legacy.success && (legacy.data.versions_count > 0 || legacy.data.ranges.length > 0)) {
        const parsedRanges = z.array(osvRangeSchema).safeParse(legacy.data.ranges);

        return {
            hasExplicitVersions: false,
            versions: [],
            ranges: parsedRanges.success ? parsedRanges.data : [],
            legacyUnknownExplicitVersions: legacy.data.versions_count > 0 && legacy.data.ranges.length === 0,
        };
    }

    return null;
}

function versionInExplicitList(
    base: SupportedEcosystem,
    version: string,
    explicitVersions: readonly string[],
): boolean {
    for (const candidate of explicitVersions) {
        if (candidate === version) return true;

        if (validEcosystemVersion(base, candidate) && compareEcosystemVersion(base, version, candidate) === 0) {
            return true;
        }
    }

    return false;
}

function evaluateOsvRanges(
    coordinate: LocalCoordinate,
    ranges: readonly z.infer<typeof osvRangeSchema>[],
    isMalware: boolean,
): AdvisoryEvaluation {
    let unresolved = false;

    for (const range of ranges) {
        if (range.type && range.type.toUpperCase() === "GIT") {
            unresolved = true;
            continue;
        }

        const events = range.events ?? [];

        if (!events.length) {
            unresolved = true;
            continue;
        }

        interface Interval {
            start: string | null;
            end: string | null;
            endInclusive: boolean;
        }

        const intervals: Interval[] = [];
        let openStart: string | null = null;

        for (const event of events) {
            if (event.introduced !== undefined) {
                if (openStart !== null) {
                    intervals.push({ start: openStart, end: null, endInclusive: false });
                }

                openStart = event.introduced.trim();
            } else if (event.fixed !== undefined) {
                intervals.push({ start: openStart, end: event.fixed.trim(), endInclusive: false });
                openStart = null;
            } else if (event.last_affected !== undefined) {
                intervals.push({ start: openStart, end: event.last_affected.trim(), endInclusive: true });
                openStart = null;
            } else if (event.limit !== undefined) {
                const lim = event.limit.trim();

                if (lim !== "*") {
                    intervals.push({ start: openStart, end: lim, endInclusive: false });
                    openStart = null;
                }
            }
        }

        if (openStart !== null) {
            intervals.push({ start: openStart, end: null, endInclusive: false });
        }

        for (const interval of intervals) {
            if (interval.start !== null && interval.start !== "" && interval.start !== "0") {
                if (!validEcosystemVersion(coordinate.base, interval.start)) {
                    unresolved = true;
                    continue;
                }

                if (compareEcosystemVersion(coordinate.base, coordinate.version, interval.start) < 0) {
                    continue;
                }
            }

            if (interval.end === null || interval.end === "") {
                return {
                    matched: true,
                    unresolved: false,
                    reason: isMalware ? "malware_package" : "unfixed_advisory",
                };
            }

            if (!validEcosystemVersion(coordinate.base, interval.end)) {
                unresolved = true;
                continue;
            }

            const cmpEnd = compareEcosystemVersion(coordinate.base, coordinate.version, interval.end);

            if (interval.endInclusive ? cmpEnd <= 0 : cmpEnd < 0) {
                return {
                    matched: true,
                    unresolved: false,
                    reason: isMalware ? "malware_package" : "below_fixed_version",
                };
            }
        }
    }

    return { matched: false, unresolved, reason: null };
}

type AdvisoryEvaluation =
    | { matched: true; unresolved: boolean; reason: LocalFinding["match_reason"] }
    | { matched: false; unresolved: boolean; reason: null };

/**
 * Evaluates a single indexed advisory row against an exact package version using
 * native ecosystem/distro version ordering (SemVer, PEP 440, dpkg, APK, RPM).
 */
export function evaluateAdvisoryRow(
    coordinate: LocalCoordinate,
    row: IndexedAdvisoryRow,
): AdvisoryEvaluation {
    const isMalware = row.is_malware || row.id.startsWith("MAL-");
    const scope = parseAffectedScope(row.affected_meta);

    if (scope) {
        if (scope.hasExplicitVersions && versionInExplicitList(coordinate.base, coordinate.version, scope.versions)) {
            return {
                matched: true,
                unresolved: false,
                reason: isMalware
                    ? "malware_package"
                    : (row.fixed_versions ?? []).some(Boolean)
                      ? "below_fixed_version"
                      : "unfixed_advisory",
            };
        }

        if (scope.ranges.length > 0) {
            return evaluateOsvRanges(coordinate, scope.ranges, isMalware);
        }

        if (scope.hasExplicitVersions) {
            return { matched: false, unresolved: false, reason: null };
        }

        if (scope.legacyUnknownExplicitVersions) {
            return { matched: false, unresolved: true, reason: null };
        }
    }

    if (isMalware) {
        return { matched: true, unresolved: false, reason: "malware_package" };
    }

    const fixed = (row.fixed_versions ?? []).filter(Boolean);

    if (!fixed.length) {
        // Advisory has no fixed version recorded yet -> conservatively affected/unfixed.
        return { matched: true, unresolved: true, reason: "unfixed_advisory" };
    }

    let validFixes = 0;
    let belowAnyFix = false;
    let atOrAboveAnyFix = false;

    for (const fixVersion of fixed) {
        if (!validEcosystemVersion(coordinate.base, fixVersion)) continue;
        validFixes += 1;
        const cmp = compareEcosystemVersion(coordinate.base, coordinate.version, fixVersion);

        if (cmp < 0) belowAnyFix = true;
        else atOrAboveAnyFix = true;
    }

    if (validFixes === 0) {
        return { matched: false, unresolved: true, reason: null };
    }

    if (atOrAboveAnyFix && !belowAnyFix) {
        return { matched: false, unresolved: false, reason: null };
    }

    if (belowAnyFix && !atOrAboveAnyFix) {
        return { matched: true, unresolved: false, reason: "below_fixed_version" };
    }

    // Multiple release branches (e.g. fixed in 1.x and 2.x): version is >= an older branch fix
    // and < a newer branch fix -> mark partial/unresolved unless exact branch is pinned.
    return { matched: false, unresolved: true, reason: null };
}

async function queryAdvisoryRows(
    sql: Sql,
    pairs: readonly { ecosystem: string; name: string }[],
    rowLimit: number,
): Promise<{ rows: IndexedAdvisoryRow[]; truncated: boolean }> {
    const placeholders = pairs.map(() => "(?,?)").join(",");
    const values = pairs.flatMap(pair => [pair.ecosystem, pair.name]);

    const fetched = await sql.all<IndexedAdvisoryRow>(
        `WITH combined AS (
             SELECT a.id, a.ecosystem, a.package_name, a.is_malware, a.summary, a.severity,
                    a.aliases, a.fixed_versions, a.modified_at, a.affected_json AS affected_meta
             FROM osv_package_advisory a
             WHERE (
                 lower(a.ecosystem),
                 CASE WHEN lower(a.ecosystem) = 'pypi' THEN regexp_replace(lower(a.package_name), '[-_.]+', '-', 'g') ELSE lower(a.package_name) END
             ) IN (${placeholders})
             UNION ALL
             SELECT c.id,
                    pkg->>'ecosystem' AS ecosystem,
                    pkg->>'name' AS package_name,
                    (c.kind = 'malware' OR c.id LIKE 'MAL-%') AS is_malware,
                    NULL::text AS summary,
                    NULL::text AS severity,
                    CASE WHEN c.cve_id IS NOT NULL THEN ARRAY[c.cve_id] ELSE ARRAY[]::text[] END AS aliases,
                    CASE WHEN NULLIF(pkg->>'fixed', '') IS NOT NULL THEN ARRAY[pkg->>'fixed'] ELSE ARRAY[]::text[] END AS fixed_versions,
                    c.revision AS modified_at,
                    jsonb_build_object('range', coalesce(pkg->>'range', '')) AS affected_meta
             FROM cve_osv_package_advisory c
             CROSS JOIN LATERAL jsonb_array_elements(c.packages) AS pkg
             WHERE c.withdrawn_at IS NULL
               AND (
                   lower(pkg->>'ecosystem'),
                   CASE WHEN lower(pkg->>'ecosystem') = 'pypi' THEN regexp_replace(lower(pkg->>'name'), '[-_.]+', '-', 'g') ELSE lower(pkg->>'name') END
               ) IN (${placeholders})
             UNION ALL
             SELECT g.id,
                    pkg->>'ecosystem' AS ecosystem,
                    pkg->>'name' AS package_name,
                    (g.kind = 'malware') AS is_malware,
                    NULL::text AS summary,
                    NULL::text AS severity,
                    CASE WHEN g.cve_id IS NOT NULL THEN ARRAY[g.cve_id] ELSE ARRAY[]::text[] END AS aliases,
                    CASE WHEN NULLIF(pkg->>'fixed', '') IS NOT NULL THEN ARRAY[pkg->>'fixed'] ELSE ARRAY[]::text[] END AS fixed_versions,
                    to_char(g.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS modified_at,
                    jsonb_build_object('range', coalesce(pkg->>'range', '')) AS affected_meta
             FROM cve_package_advisory g
             CROSS JOIN LATERAL jsonb_array_elements(g.packages) AS pkg
             WHERE g.withdrawn_at IS NULL
               AND (
                   lower(pkg->>'ecosystem'),
                   CASE WHEN lower(pkg->>'ecosystem') = 'pypi' THEN regexp_replace(lower(pkg->>'name'), '[-_.]+', '-', 'g') ELSE lower(pkg->>'name') END
               ) IN (${placeholders})
         ), dedup AS (
             SELECT DISTINCT ON (
                 id,
                 lower(ecosystem),
                 CASE WHEN lower(ecosystem) = 'pypi' THEN regexp_replace(lower(package_name), '[-_.]+', '-', 'g') ELSE lower(package_name) END
             ) *
             FROM combined
             ORDER BY
                 id,
                 lower(ecosystem),
                 CASE WHEN lower(ecosystem) = 'pypi' THEN regexp_replace(lower(package_name), '[-_.]+', '-', 'g') ELSE lower(package_name) END,
                 modified_at DESC NULLS LAST,
                 (summary IS NOT NULL) DESC
         )
         SELECT a.id, a.ecosystem, a.package_name, a.is_malware, a.summary, a.severity,
                a.aliases, a.fixed_versions, a.modified_at, a.affected_meta,
                ep.epss, ep.percentile AS epss_percentile,
                EXISTS (SELECT 1 FROM kev_annotation k WHERE k.cve_id = ANY(array_prepend(a.id, a.aliases))) AS in_kev,
                EXISTS (SELECT 1 FROM euvd_exploited ev WHERE ev.cve_id = ANY(array_prepend(a.id, a.aliases))) AS in_euvd,
                EXISTS (SELECT 1 FROM cve_exploitation_evidence ze WHERE ze.withdrawn_at IS NULL AND ze.cve_id = ANY(array_prepend(a.id, a.aliases))) AS in_zero_day
         FROM dedup a
         LEFT JOIN LATERAL (
             SELECT e.epss, e.percentile
             FROM epss_scores e
             WHERE e.cve_id = ANY(array_prepend(a.id, a.aliases))
             ORDER BY e.epss DESC, e.percentile DESC, e.cve_id
             LIMIT 1
         ) ep ON true
         ORDER BY a.is_malware DESC, in_zero_day DESC, in_kev DESC, COALESCE(ep.epss, 0) DESC, a.modified_at DESC, a.id
         LIMIT ${rowLimit + 1}`,
        [...values, ...values, ...values],
    );

    const truncated = fetched.length > rowLimit;
    const rows = truncated ? fetched.slice(0, rowLimit) : fetched;

    return { rows, truncated };
}

export async function evaluateLocalPackages(
    sql: Sql,
    coordinates: readonly LocalCoordinate[],
    now: string,
): Promise<LocalAssessmentResult[]> {
    const uniquePairs = new Map<string, { ecosystem: string; name: string }>();

    for (const coord of coordinates) {
        const ecoKey = coord.ecosystem.toLowerCase();
        const nameKey = canonicalPackageName(coord.base, coord.name);
        uniquePairs.set(`${ecoKey}\0${nameKey}`, { ecosystem: ecoKey, name: nameKey });
        // Also match base ecosystem name (e.g. "debian" when queried as "Debian:12")
        const baseKey = coord.base.toLowerCase();

        if (baseKey !== ecoKey) {
            uniquePairs.set(`${baseKey}\0${nameKey}`, { ecosystem: baseKey, name: nameKey });
        }
    }

    const pairs = [...uniquePairs.values()];
    const batchResult = await queryAdvisoryRows(sql, pairs, LOCAL_ASSESSMENT_ROW_LIMIT);
    const byKey = new Map<string, IndexedAdvisoryRow[]>();
    const truncatedKeys = new Set<string>();

    if (!batchResult.truncated) {
        for (const row of batchResult.rows) {
            const key = canonicalRowKey(row.ecosystem, row.package_name);
            const list = byKey.get(key);

            if (list) list.push(row);
            else byKey.set(key, [row]);
        }
    } else if (pairs.length === 1) {
        const only = pairs[0]!;
        const onlyKey = `${only.ecosystem}\0${only.name}`;
        truncatedKeys.add(onlyKey);

        for (const row of batchResult.rows) {
            const key = canonicalRowKey(row.ecosystem, row.package_name);
            const list = byKey.get(key);

            if (list) list.push(row);
            else byKey.set(key, [row]);
        }
    } else {
        // Batch hit the shared row cap: isolate per coordinate pair so crowded packages cannot starve siblings.
        for (const pair of pairs) {
            const single = await queryAdvisoryRows(sql, [pair], LOCAL_ASSESSMENT_ROW_LIMIT);
            const pairKey = `${pair.ecosystem}\0${pair.name}`;

            if (single.truncated) truncatedKeys.add(pairKey);

            for (const row of single.rows) {
                const key = canonicalRowKey(row.ecosystem, row.package_name);
                const list = byKey.get(key);

                if (list) list.push(row);
                else byKey.set(key, [row]);
            }
        }
    }

    return coordinates.map(coord => {
        const ecoKey = coord.ecosystem.toLowerCase();
        const baseKey = coord.base.toLowerCase();
        const nameKey = canonicalPackageName(coord.base, coord.name);

        const exactKey = `${ecoKey}\0${nameKey}`;
        const basePairKey = `${baseKey}\0${nameKey}`;
        const exactRows = byKey.get(exactKey) ?? [];
        const baseRows = baseKey !== ecoKey ? (byKey.get(basePairKey) ?? []) : [];
        const seen = new Set<string>();
        const candidates: IndexedAdvisoryRow[] = [];

        for (const row of [...exactRows, ...baseRows]) {
            if (seen.has(row.id)) continue;
            seen.add(row.id);
            candidates.push(row);
        }

        const findings: LocalFinding[] = [];
        const gaps = new Set<string>();

        if (truncatedKeys.has(exactKey) || (baseKey !== ecoKey && truncatedKeys.has(basePairKey))) {
            gaps.add("candidate_set_truncated");
        }

        for (const row of candidates) {
            const verdict = evaluateAdvisoryRow(coord, row);

            if (verdict.unresolved) gaps.add("unresolved_version_range");

            if (verdict.matched) {
                findings.push({
                    id: row.id,
                    kind: row.is_malware || row.id.startsWith("MAL-") ? "malware" : "vulnerability",
                    summary: row.summary,
                    severity: row.severity,
                    aliases: row.aliases ?? [],
                    fixed_versions: row.fixed_versions ?? [],
                    modified_at: row.modified_at,
                    epss: row.epss,
                    epss_percentile: row.epss_percentile,
                    in_kev: row.in_kev,
                    in_euvd: row.in_euvd,
                    in_zero_day: Boolean(row.in_zero_day),
                    url: `https://osv.dev/vulnerability/${encodeURIComponent(row.id)}`,
                    match_reason: verdict.reason,
                });
            }
        }

        const status: LocalAssessmentResult["status"] = gaps.size
            ? "partial"
            : findings.length
              ? "matched"
              : "no_match";

        const policy_verdict: PolicyVerdict = findings.some(f => f.kind === "malware")
            ? "reject_malware"
            : findings.some(f => f.in_zero_day || f.in_kev)
              ? "reject_exploited"
              : findings.length
                ? "warn_vulnerable"
                : status === "partial"
                  ? "warn_partial"
                  : "allow";

        return {
            package: { ecosystem: coord.ecosystem, name: coord.name, version: coord.version },
            status,
            policy_verdict,
            findings,
            gaps: [...gaps],
            source: { mode: "local_index", evaluated_at: now },
        };
    });
}

export async function assessLocalPackagesRequest(
    request: Request,
    sql: Sql,
    now: string,
): Promise<Response> {
    let coordinates: LocalCoordinate[];

    try {
        const input = object(JSON.parse(await boundedBody(request.body, 32 * 1024)));

        if (Object.keys(input).join() !== "packages") throw new Error("unexpected fields");
        const raw = input.packages;

        if (!Array.isArray(raw) || !raw.length || raw.length > MAX_LOCAL_PACKAGES) {
            throw new Error("invalid package batch size");
        }

        coordinates = raw.map(entry => parseLocalCoordinate(object(entry)));
    } catch (error) {
        const tooLarge = error instanceof Error && error.message === "body exceeds limit";

        return Response.json(
            {
                error: tooLarge
                    ? "request too large"
                    : `expected 1–${MAX_LOCAL_PACKAGES} exact package coordinates (npm, PyPI, crates.io, Go, Debian, Ubuntu, Alpine, Red Hat, Fedora, Rocky Linux, AlmaLinux, SUSE, Wolfi)`,
            },
            { status: tooLarge ? 413 : 400 },
        );
    }

    const results = await evaluateLocalPackages(sql, coordinates, now);

    const summary = {
        total: results.length,
        rejected: results.filter(
            r => r.policy_verdict === "reject_malware" || r.policy_verdict === "reject_exploited",
        ).length,
        warned: results.filter(
            r => r.policy_verdict === "warn_vulnerable" || r.policy_verdict === "warn_partial",
        ).length,
        allowed: results.filter(r => r.policy_verdict === "allow").length,
        malware_count: results.filter(r => r.findings.some(f => f.kind === "malware")).length,
        zero_day_count: results.filter(r => r.findings.some(f => f.in_zero_day)).length,
        kev_count: results.filter(r => r.findings.some(f => f.in_kev)).length,
    };

    return Response.json(
        {
            schema_version: 2,
            matcher_version: 2,
            mode: "local_index",
            scope: "pre_indexed_exact_version_assessment",
            summary,
            results,
        },
        { headers: { "Cache-Control": "no-store" } },
    );
}
