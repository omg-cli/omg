import type { Sql } from "./storage";
import { canonicalPackageName } from "./version-compare";

export type PackageName = { ecosystem: string; name: string };

export type PackageAdvisory = {
    id: string;
    ecosystem: string;
    package_name: string;
    is_malware: boolean;
    summary: string | null;
    severity: string | null;
    aliases: string[];
    fixed_versions: string[];
    modified_at: string | null;
    epss: number | null;
    epss_percentile: number | null;
    in_kev: boolean;
    in_euvd: boolean;
};

export function packageAdvisories(sql: Sql, packages: readonly PackageName[], limit: number) {
    const placeholders = packages.map(() => "(?,?)").join(",");

    const values = packages.flatMap(({ ecosystem, name }) => [
        ecosystem.trim().toLowerCase(),
        canonicalPackageName(ecosystem, name),
    ]);

    return sql.all<PackageAdvisory>(
        `SELECT a.id, a.ecosystem, a.package_name, a.is_malware, a.summary, a.severity,
                a.aliases, a.fixed_versions, a.modified_at,
                ep.epss, ep.percentile AS epss_percentile,
                EXISTS (SELECT 1 FROM kev_annotation k WHERE k.cve_id = ANY(array_prepend(a.id, a.aliases))) AS in_kev,
                EXISTS (SELECT 1 FROM euvd_exploited ev WHERE ev.cve_id = ANY(array_prepend(a.id, a.aliases))) AS in_euvd
         FROM osv_package_advisory a
         LEFT JOIN LATERAL (
             SELECT e.epss, e.percentile
             FROM epss_scores e
             WHERE e.cve_id = ANY(array_prepend(a.id, a.aliases))
             ORDER BY e.epss DESC, e.percentile DESC, e.cve_id
             LIMIT 1
         ) ep ON true
         WHERE (
             lower(a.ecosystem),
             CASE WHEN lower(a.ecosystem) = 'pypi' THEN regexp_replace(lower(a.package_name), '[-_.]+', '-', 'g') ELSE lower(a.package_name) END
         ) IN (${placeholders})
         ORDER BY a.is_malware DESC, in_kev DESC, COALESCE(ep.epss, 0) DESC, a.modified_at DESC,
                  a.id, a.ecosystem, a.package_name
         LIMIT ?`,
        [...values, limit],
    );
}
