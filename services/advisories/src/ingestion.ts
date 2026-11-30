import {
    LIMITS,
    SOURCES,
    boundedBody,
    cveServicesUrl,
    parseArch,
    parseCve,
    parseKev,
    sha256,
    string,
    type Feed,
} from "./domain";
import { Store, type Command } from "./storage";
import { deltaBatch, readDeltaCursor } from "./delta";
import { kevMirror, recentCveHints } from "./publisher";

const CVE_CHECKPOINT_INTERVAL = 128;

export type Fetcher = (url: string, init?: RequestInit) => Promise<Response>;

export async function ingestCveGroups<T extends { id: string }>(
    records: readonly T[],
    ingest: (record: T) => Promise<void>,
) {
    const byId = new Map<string, T[]>();

    for (const record of records) {
        const group = byId.get(record.id);

        if (group) group.push(record);
        else byId.set(record.id, [record]);
    }

    const groups = [...byId.values()];

    for (let start = 0; start < groups.length; start += 4) {
        const outcomes = await Promise.allSettled(
            groups.slice(start, start + 4).map(async (group) => {
                for (const record of group) await ingest(record);
            }),
        );

        const failed = outcomes.find((outcome) => outcome.status === "rejected");

        if (failed) throw failed.reason;
    }
}

export async function upstream(
    url: string,
    etag: string | null,
    fetcher: Fetcher,
): Promise<Response> {
    const response = await fetcher(url, {
        headers: etag ? { "If-None-Match": etag } : {},
        redirect: "manual",
        signal: AbortSignal.timeout(20_000),
    });

    if (response.status !== 304 && !response.ok) {
        void response.body?.cancel().catch(() => undefined);
        throw new Error(`upstream HTTP ${response.status}`);
    }

    return response;
}

export async function refreshSnapshot(
    store: Store,
    source: "arch" | "kev",
    fetcher: Fetcher,
    now: string,
) {
    const checkpoint = await store.checkpoint(source);

    if (!checkpoint) throw new Error("missing migration");

    const primary = await upstream(SOURCES[source], checkpoint.etag, fetcher).catch(error => {
        if (source !== "kev") throw error;

        return null;
    });

    const response = primary ?? await upstream(kevMirror, null, fetcher);

    if (response.status === 304) {
        if (!primary || !checkpoint.object_key)
            throw new Error("304 without stored snapshot");
        await store.sql.batch([
            {
                sql: "UPDATE source_checkpoint SET checked_at=?,complete=1,error=NULL WHERE source=?",
                values: [now, source],
            },
        ]);

        return;
    }

    const raw = await boundedBody(response.body, LIMITS.feed);
    const revision = source === "arch" ? now : parseKev(raw).revision;

    if (source === "arch") parseArch(raw);

    if (
        source === "kev" &&
        checkpoint.revision &&
        revision < checkpoint.revision
    )
        throw new Error("KEV revision rollback");
    const hash = await sha256(raw);
    const key = `${source}/${hash}.json`;

    if (checkpoint.payload_sha256 !== hash) await store.raw.put(key, raw);
    const annotations: Command[] = [];

    if (source === "kev" && checkpoint.payload_sha256 !== hash) {
        const entries = JSON.stringify(parseKev(raw).entries);

        if (new TextEncoder().encode(entries).byteLength > 1_900_000)
            throw new Error("KEV annotations exceed D1 string budget");
        annotations.push(
            { sql: "DELETE FROM kev_annotation", values: [] },
            {
                sql: "INSERT INTO kev_annotation(cve_id,payload_json,catalog_sha256) SELECT json_extract(value,'$.cveID'),value,? FROM json_each(?)",
                values: [hash, entries],
            },
        );
    }

    await store.sql.batch([
        ...annotations,
        {
            sql: "UPDATE source_checkpoint SET checked_at=?,fetched_at=?,etag=?,complete=1,bootstrap_complete=1,error=NULL,object_key=?,payload_sha256=?,revision=? WHERE source=?",
            values: [
                now,
                now,
                primary?.headers.get("etag") ?? null,
                key,
                hash,
                revision,
                source,
            ],
        },
    ]);
}

export async function refreshCves(
    store: Store,
    fetcher: Fetcher,
    now: string,
    batchSize = LIMITS.deltaRecords,
) {
    const checkpoint = await store.checkpoint("cve");

    if (!checkpoint) throw new Error("missing migration");

    const validator = checkpoint.complete && checkpoint.revision ? checkpoint.etag : null;

    const response = await upstream(SOURCES.cve, validator, fetcher);

    if (response.status === 304) {
        if (!validator) throw new Error("unexpected CVE delta revalidation");

        await store.sql.batch([
            {
                sql: "UPDATE source_checkpoint SET checked_at=?,error=NULL WHERE source=?",
                values: [now, "cve"],
            },
        ]);

        return;
    }

    const cursor = checkpoint.cursor ? readDeltaCursor(checkpoint.cursor) : null;

    const { batch, caughtUp, cursorAt, latestCursor } = await deltaBatch(
        response.body,
        cursor,
        batchSize,
    );

    if (checkpoint.revision) {
        const completed = readDeltaCursor(checkpoint.revision);

        if (latestCursor.event < completed.event ||
            (latestCursor.event === completed.event && latestCursor.offset < completed.offset))
            throw new Error("CVE delta publisher watermark moved backwards");
    }

    const pages = Math.max(1, Math.ceil(batch.length / CVE_CHECKPOINT_INTERVAL));

    for (let page = 0; page < pages; page++) {
        const start = page * CVE_CHECKPOINT_INTERVAL;
        const records = batch.slice(start, start + CVE_CHECKPOINT_INTERVAL);
        await ingestCveGroups(records.map(({ item }) => item), async (item) => {
            let raw: string;
            let sourceUrl: string | undefined;

            try {
                const record = await upstream(item.url, null, fetcher);
                raw = await boundedBody(record.body, LIMITS.cveRecord);
            } catch (originalError) {
                sourceUrl = cveServicesUrl(item.id);

                try {
                    const direct = await upstream(sourceUrl, null, fetcher);
                    raw = await boundedBody(direct.body, LIMITS.cveRecord);
                } catch {
                    throw originalError;
                }

                const received = parseCve(raw, item.id);

                if (!received.supported || received.modified < item.modified || received.modified > now) {
                    throw new Error("CVE Services did not return the required published revision");
                }
            }

            await store.cve(raw, now, item.id, sourceUrl);
        });
        const last = records.at(-1);
        const finished = caughtUp && page === pages - 1;

        await store.sql.batch([
            {
                sql: "UPDATE source_checkpoint SET cursor=?,checked_at=?,fetched_at=?,etag=?,complete=?,revision=?,error=NULL WHERE source=?",
                values: [
                    last ? JSON.stringify(cursorAt(last)) : checkpoint.cursor,
                    now,
                    now,
                    finished ? response.headers.get("etag") : null,
                    Number(finished),
                    finished ? JSON.stringify(latestCursor) : checkpoint.revision,
                    "cve",
                ],
            },
        ]);
    }
}

export async function refreshSource(
    store: Store,
    source: Feed,
    fetcher: Fetcher,
    now: string,
    batchSize = LIMITS.deltaRecords,
): Promise<boolean> {
    const owner = crypto.randomUUID();

    if (!(await store.lease(source, owner, now))) return false;
    const writer = store.writer(source, owner);
    await writer.sql.batch([
        {
            sql: "INSERT INTO ingestion_run(id,source,started_at) VALUES(?,?,?)",
            values: [owner, source, now],
        },
    ]);

    try {
        if (source === "cve")
            await refreshCves(writer, fetcher, now, batchSize);
        else await refreshSnapshot(writer, source, fetcher, now);
        await writer.sql.batch([
            {
                sql: "UPDATE ingestion_run SET finished_at=? WHERE id=?",
                values: [now, owner],
            },
        ]);
    } catch (error) {
        const message =
            error instanceof Error
                ? error.message.slice(0, 200)
                : "ingestion failed";

        await writer.sql.batch([
            {
                sql: "UPDATE source_checkpoint SET error=?,complete=0 WHERE source=?",
                values: [message, source],
            },
            {
                sql: "UPDATE ingestion_run SET finished_at=?,error=? WHERE id=?",
                values: [now, message, owner],
            },
        ]);
        console.error(
            JSON.stringify({
                event: "ingestion_failed",
                source,
                error: message,
            }),
        );
    } finally {
        await store.release(source, owner);
    }

    return true;
}

export async function refresh(
    store: Store,
    fetcher: Fetcher,
    now = new Date().toISOString(),
    batchSize = LIMITS.deltaRecords,
) {
    for (const source of ["cve", "arch", "kev"] satisfies Feed[]) {
        await refreshSource(store, source, fetcher, now, batchSize);
    }

    await store.sql.batch([
        {
            sql: "DELETE FROM ingestion_run WHERE started_at < ?",
            values: [
                new Date(Date.parse(now) - 7 * 24 * 60 * 60_000).toISOString(),
            ],
        },
    ]);
}

export async function refreshScheduledAdvisories(
    store: Store,
    fetcher: Fetcher,
    scheduledTime: number,
    batchSize: number,
) {
    const scheduled = new Date(scheduledTime);
    const now = new Date().toISOString();

    if (scheduled.getUTCMinutes() % 5 === 0) {
        await refresh(store, fetcher, now, batchSize);
        await reconcilePublishedCves(store, fetcher, new Date().toISOString());
    } else {
        await refreshSource(store, "cve", fetcher, now, batchSize);
    }
}

export async function reconcilePublishedCves(store: Store, fetcher: Fetcher, now: string) {
    const hints = await recentCveHints(fetcher, now).catch(() => {
        console.warn(JSON.stringify({ event: "cve_secondary_discovery_unavailable" }));

        return [];
    });

    if (hints.length === 0) return;
    const owner = crypto.randomUUID();

    if (!(await store.lease("cve", owner, now))) return;
    const writer = store.writer("cve", owner);

    try {
        const known = await writer.sql.all<{ id: string; modified_at: string }>(
            `SELECT id,modified_at FROM source_record WHERE id IN (${hints.map(() => "?").join(",")})`,
            hints.map(hint => hint.id),
        );

        const byId = new Map(known.map(row => [row.id, row.modified_at]));
        const pending = hints.filter(hint => (byId.get(hint.id) ?? "") < hint.modified).slice(0, 12);
        let recovered = 0;
        let unavailable = 0;
        await ingestCveGroups(pending, async hint => {
            const url = cveServicesUrl(hint.id);
            let raw: string;

            try {
                const response = await fetcher(url, { redirect: "manual", signal: AbortSignal.timeout(5_000) });

                if (!response.ok) {
                    void response.body?.cancel().catch(() => undefined);
                    unavailable++;

                    return;
                }

                raw = await boundedBody(response.body, LIMITS.cveRecord);
                const canonical = parseCve(raw, hint.id);

                if (!canonical.supported || canonical.modified < hint.modified || canonical.modified > now) {
                    unavailable++;

                    return;
                }
            } catch {
                unavailable++;

                return;
            }

            await writer.cve(raw, now, hint.id, url);
            recovered++;
        });

        if (pending.length) console.info(JSON.stringify({ event: "cve_secondary_reconciliation", recovered, unavailable }));
    } finally {
        await store.release("cve", owner);
    }
}

type IngestEnvelope = ReturnType<typeof import("./domain").object>;

export function parseBatch(batch: IngestEnvelope, maximum = LIMITS.records): string[] {
    if (
        batch.source !== "cve" ||
        !Array.isArray(batch.records) ||
        batch.records.length === 0 ||
        batch.records.length > maximum
    )
        throw new Error("invalid ingest batch");

    return batch.records.map((item) => string(item));
}
