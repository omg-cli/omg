import { tmpdir } from "node:os";
import { join } from "node:path";
import { rm, writeFile } from "node:fs/promises";
import postgres from "postgres";
import yauzl from "yauzl";
import { z } from "zod";
import { canonicalPackageName } from "../src/version-compare";

const optionalText = z.string().nullable().catch(null);

const recordSchema = z.object({
    id: z.string().nullish(),
    withdrawn: z.unknown().optional(),
    summary: optionalText,
    aliases: z.unknown().optional(),
    database_specific: z.object({ severity: optionalText }).nullable().catch(null),
    modified: optionalText,
    published: optionalText,
    affected: z.unknown().optional(),
});

const osvRangeEventSchema = z.object({
    introduced: z.string().optional(),
    fixed: z.string().optional(),
    last_affected: z.string().optional(),
    limit: z.string().optional(),
});

const osvRangeItemSchema = z.object({
    type: z.string().optional(),
    events: z.array(osvRangeEventSchema).optional(),
});

const affectedSchema = z.looseObject({
    package: z.unknown().optional(),
    versions: z.array(z.string()).optional(),
    ranges: z.array(osvRangeItemSchema).optional(),
});

const affectedItems = z.array(affectedSchema).nullish();

const packageSchema = z.object({ ecosystem: z.string().nullish(), name: z.string().nullish() });

const rangesSchema = z.array(z.object({ events: z.array(z.object({ fixed: optionalText })).nullish() })).nullish();

type OsvAffected = z.infer<typeof affectedSchema>;

export interface AdvisoryRow {
    id: string;
    ecosystem: string;
    package_name: string;
    is_malware: boolean;
    summary: string | null;
    severity: string | null;
    aliases: string[];
    fixed_versions: string[];
    affected_json: OsvAffected[];
    modified_at: string | null;
    published_at: string | null;
}

export interface AdvisoryReconciliation {
    id: string;
    modified_at: string | null;
    withdrawn: boolean;
    rows: AdvisoryRow[];
}

const OSV_ORIGIN = "https://osv-vulnerabilities.storage.googleapis.com";

const BATCH_SIZE = 250;

export function parseArgs(argv: readonly string[]) {
    let ecosystem = "";
    let limit = Number.POSITIVE_INFINITY;
    let dryRun = false;

    for (let i = 0; i < argv.length; i += 1) {
        const arg = argv[i]!;

        if (arg === "--ecosystem") {
            const value = argv[i + 1];

            if (!value || value.startsWith("--")) {
                throw new Error("Missing value for --ecosystem");
            }

            ecosystem = value;
            i += 1;
        } else if (arg === "--limit") {
            const value = argv[i + 1];

            if (!value || value.startsWith("--") || !/^[1-9]\d*$/.test(value)) {
                throw new Error(`Invalid --limit value: ${value ?? "(missing)"}`);
            }

            const parsed = Number(value);

            if (!Number.isSafeInteger(parsed) || parsed <= 0) {
                throw new Error(`Invalid --limit value: ${value}`);
            }

            limit = parsed;
            i += 1;
        } else if (arg === "--dry-run") {
            dryRun = true;
        } else {
            throw new Error(`Unknown argument: ${arg}`);
        }
    }

    if (!ecosystem) {
        throw new Error(
            "Usage: bun scripts/backfill-osv.ts --ecosystem <Debian|Ubuntu|Alpine|Red Hat|crates.io|Go|PyPI|npm> [--limit N] [--dry-run]",
        );
    }

    return { ecosystem, limit, dryRun };
}

export function extractAdvisory(record: z.infer<typeof recordSchema>): AdvisoryReconciliation | null {
    const id = record.id?.trim();

    if (!id) return null;

    if (record.withdrawn) {
        const withdrawnAt = optionalText.parse(record.withdrawn);

        return {
            id,
            modified_at: record.modified ?? withdrawnAt,
            withdrawn: true,
            rows: [],
        };
    }

    const isMalware = id.startsWith("MAL-");
    const summary = record.summary?.slice(0, 500) ?? null;
    const severity = record.database_specific?.severity?.slice(0, 32) ?? null;

    const aliases = Array.isArray(record.aliases)
        ? record.aliases.map(value => optionalText.parse(value)).filter(value => value !== null).slice(0, 64)
        : [];

    const grouped = new Map<
        string,
        { ecosystem: string; name: string; fixed: Set<string>; affected: OsvAffected[] }
    >();

    for (const item of affectedItems.parse(record.affected) ?? []) {
        const pkg = packageSchema.nullish().parse(item.package);
        const eco = pkg?.ecosystem?.trim();
        const rawName = pkg?.name?.trim();

        if (!eco || !rawName) continue;
        const indexedName = eco.toLowerCase() === "pypi" ? canonicalPackageName(eco, rawName) : rawName;
        const key = `${eco.toLowerCase()}\0${canonicalPackageName(eco, rawName)}`;
        let entry = grouped.get(key);

        if (!entry) {
            entry = { ecosystem: eco, name: indexedName, fixed: new Set(), affected: [] };
            grouped.set(key, entry);
        }

        entry.affected.push(item);

        for (const range of rangesSchema.parse(item.ranges) ?? []) {
            for (const event of range.events ?? []) {
                const fixed = event.fixed?.trim();

                if (fixed) entry.fixed.add(fixed);
            }
        }
    }

    const rows: AdvisoryRow[] = [];

    for (const entry of grouped.values()) {
        rows.push({
            id,
            ecosystem: entry.ecosystem,
            package_name: entry.name,
            is_malware: isMalware,
            summary,
            severity,
            aliases,
            fixed_versions: [...entry.fixed].slice(0, 64),
            affected_json: entry.affected,
            modified_at: record.modified,
            published_at: record.published,
        });
    }

    return {
        id,
        modified_at: record.modified,
        withdrawn: false,
        rows,
    };
}

export function extractRows(record: z.infer<typeof recordSchema>): AdvisoryRow[] {
    return extractAdvisory(record)?.rows ?? [];
}

export interface ReconciliationBatchPayload {
    withdrawn: { id: string; modified_at: string | null }[];
    rows: AdvisoryRow[];
    active: { id: string; modified_at: string | null; packages: { ecosystem: string; package_name: string }[] }[];
}

export function buildReconciliationBatch(advisories: readonly AdvisoryReconciliation[]): ReconciliationBatchPayload {
    const withdrawn: { id: string; modified_at: string | null }[] = [];
    const rows: AdvisoryRow[] = [];
    const active: { id: string; modified_at: string | null; packages: { ecosystem: string; package_name: string }[] }[] = [];

    for (const advisory of advisories) {
        if (advisory.withdrawn) {
            withdrawn.push({ id: advisory.id, modified_at: advisory.modified_at });
            continue;
        }

        rows.push(...advisory.rows);
        active.push({
            id: advisory.id,
            modified_at: advisory.modified_at,
            packages: advisory.rows.map(row => ({
                ecosystem: row.ecosystem.toLowerCase(),
                package_name: canonicalPackageName(row.ecosystem, row.package_name),
            })),
        });
    }

    return { withdrawn, rows, active };
}

async function flushBatch(sql: postgres.Sql, advisories: readonly AdvisoryReconciliation[]) {
    if (!advisories.length) return;
    const { withdrawn, rows, active } = buildReconciliationBatch(advisories);

    await sql.begin(async tx => {
        if (withdrawn.length) {
            await tx`
                DELETE FROM public.osv_package_advisory AS stored
                 USING jsonb_to_recordset(${JSON.stringify(withdrawn)}::text::jsonb)
                       AS w(id text, modified_at text)
                 WHERE stored.id = w.id
                   AND (stored.modified_at IS NULL OR w.modified_at IS NULL OR w.modified_at >= stored.modified_at)
            `;
        }

        if (rows.length) {
            await tx`
                INSERT INTO public.osv_package_advisory AS stored (
                    id, ecosystem, package_name, is_malware, summary, severity,
                    aliases, fixed_versions, affected_json, modified_at, published_at
                )
                SELECT id, ecosystem, package_name, is_malware, summary, severity,
                       aliases, fixed_versions, affected_json, modified_at, published_at
                  FROM jsonb_to_recordset(${JSON.stringify(rows)}::text::jsonb)
                       AS r(id text, ecosystem text, package_name text, is_malware boolean,
                            summary text, severity text, aliases text[], fixed_versions text[],
                            affected_json jsonb, modified_at text, published_at text)
                ON CONFLICT (id, ecosystem, package_name) DO UPDATE SET
                    is_malware = excluded.is_malware,
                    summary = coalesce(excluded.summary, stored.summary),
                    severity = coalesce(excluded.severity, stored.severity),
                    aliases = excluded.aliases,
                    fixed_versions = excluded.fixed_versions,
                    affected_json = excluded.affected_json,
                    modified_at = excluded.modified_at,
                    published_at = coalesce(excluded.published_at, stored.published_at)
                WHERE stored.modified_at IS NULL OR excluded.modified_at >= stored.modified_at
            `;
        }

        if (active.length) {
            await tx`
                DELETE FROM public.osv_package_advisory AS stored
                 USING jsonb_to_recordset(${JSON.stringify(active)}::text::jsonb)
                       AS a(id text, modified_at text, packages jsonb)
                 WHERE stored.id = a.id
                   AND (stored.modified_at IS NULL OR a.modified_at IS NULL OR a.modified_at >= stored.modified_at)
                   AND NOT EXISTS (
                       SELECT 1
                         FROM jsonb_to_recordset(a.packages) AS p(ecosystem text, package_name text)
                        WHERE lower(stored.ecosystem) = p.ecosystem
                          AND (
                              CASE
                                  WHEN lower(stored.ecosystem) = 'pypi'
                                  THEN regexp_replace(lower(stored.package_name), '[-_.]+', '-', 'g')
                                  ELSE lower(stored.package_name)
                              END
                          ) = p.package_name
                   )
            `;
        }
    });
}

async function readZipEntries(
    zipPath: string,
    limit: number,
    onAdvisories: (advisories: AdvisoryReconciliation[]) => Promise<void>,
) {
    return new Promise<{ files: number; rows: number; withdrawn: number }>((resolve, reject) => {
        yauzl.open(zipPath, { lazyEntries: true }, (err, zipfile) => {
            if (err || !zipfile) return reject(err ?? new Error("Failed to open OSV zip"));
            let files = 0;
            let totalRows = 0;
            let withdrawnCount = 0;
            let buffer: AdvisoryReconciliation[] = [];
            let bufferedRows = 0;

            const finish = async () => {
                try {
                    if (buffer.length) {
                        await onAdvisories(buffer);
                        buffer = [];
                        bufferedRows = 0;
                    }

                    resolve({ files, rows: totalRows, withdrawn: withdrawnCount });
                } catch (flushErr) {
                    reject(flushErr);
                }
            };

            zipfile.on("error", reject);
            zipfile.on("end", () => void finish());
            zipfile.on("entry", (entry: yauzl.Entry) => {
                if (!entry.fileName.endsWith(".json") || files >= limit) {
                    if (files >= limit) {
                        zipfile.close();
                        void finish();

                        return;
                    }

                    zipfile.readEntry();

                    return;
                }

                zipfile.openReadStream(entry, (streamErr, stream) => {
                    if (streamErr || !stream) return reject(streamErr ?? new Error("Stream failed"));
                    const chunks: Buffer[] = [];
                    stream.on("data", (chunk: Buffer) => chunks.push(chunk));
                    stream.on("error", reject);
                    stream.on("end", async () => {
                        try {
                            files += 1;
                            const parsed: unknown = JSON.parse(Buffer.concat(chunks).toString("utf8"));
                            const advisory = extractAdvisory(recordSchema.parse(parsed));

                            if (advisory) {
                                totalRows += advisory.rows.length;

                                if (advisory.withdrawn) withdrawnCount += 1;
                                buffer.push(advisory);
                                bufferedRows += Math.max(1, advisory.rows.length);

                                if (bufferedRows >= BATCH_SIZE) {
                                    const toWrite = buffer;
                                    buffer = [];
                                    bufferedRows = 0;
                                    await onAdvisories(toWrite);
                                }
                            }

                            zipfile.readEntry();
                        } catch (parseErr) {
                            reject(parseErr);
                        }
                    });
                });
            });
            zipfile.readEntry();
        });
    });
}

async function main() {
    const { ecosystem, limit, dryRun } = parseArgs(process.argv.slice(2));
    const url = `${OSV_ORIGIN}/${encodeURIComponent(ecosystem)}/all.zip`;
    console.log(`Downloading ${url} ...`);
    const response = await fetch(url, { redirect: "manual" });

    if (!response.ok) throw new Error(`Failed to download ${url}: HTTP ${response.status}`);
    const zipBytes = Buffer.from(await response.arrayBuffer());
    const tmpPath = join(tmpdir(), `osv-${ecosystem.replace(/[^a-z0-9]/gi, "_")}-${Date.now()}.zip`);
    await writeFile(tmpPath, zipBytes);

    const databaseUrl = process.env.DATABASE_URL;

    if (!dryRun && !databaseUrl) {
        await rm(tmpPath, { force: true });
        throw new Error("DATABASE_URL is required unless --dry-run is passed");
    }

    const sql = dryRun
        ? null
        : postgres(databaseUrl!, { max: 2, prepare: false, connection: { application_name: "omg-osv-backfill" } });

    try {
        const stats = await readZipEntries(tmpPath, limit, async batch => {
            if (sql) await flushBatch(sql, batch);
        });

        console.log(
            JSON.stringify({
                ecosystem,
                dry_run: dryRun,
                zip_bytes: zipBytes.byteLength,
                advisory_files: stats.files,
                package_rows: stats.rows,
            }),
        );
    } finally {
        await rm(tmpPath, { force: true });

        if (sql) await sql.end({ timeout: 2 });
    }
}

if (import.meta.main) {
    void main().catch(error => {
        console.error(error instanceof Error ? error.message : String(error));
        process.exit(1);
    });
}
