import { LIMITS, boundedBody, cveId, cveServicesUrl, date, object, parseCve } from "./domain";
import { ingestCveGroups, type Fetcher } from "./ingestion";
import { type Store } from "./storage";

export const NVD_RECONCILIATION_CRON = "3-58/5 * * * *";

const ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0";

const STATE_KEY = "reconciliation/nvd-v1.json";

const LEASE = "reconciliation:nvd";

const PAGE_SIZE = 100;

const VERIFY_LIMIT = 12;

const HOUR = 60 * 60_000;

const INTERVAL = 2 * HOUR;

interface NvdCheckpoint {
    window_start: string;
    window_end: string;
    checked_at: string;
    next_index: number;
    last_completed_at: string | null;
    verified_through: string | null;
    complete: boolean;
    error: "upstream_unavailable" | "verification_pending" | null;
}

function nonnegativeInteger(row: ReturnType<typeof object>, key: string) {
    const value = row[key];

    if (!Number.isSafeInteger(value) || Number(value) < 0) throw new Error("invalid NVD pagination");

    return Number(value);
}

async function readCheckpoint(store: Store): Promise<NvdCheckpoint | null> {
    const state = await store.raw.get(STATE_KEY);

    if (!state) return null;
    const row = object(JSON.parse(await state.text()));
    const error = row.error;

    if ((row.complete !== true && row.complete !== false) ||
        (error !== null && error !== "upstream_unavailable" && error !== "verification_pending")) {
        throw new Error("invalid NVD checkpoint");
    }

    return {
        window_start: date(row.window_start),
        window_end: date(row.window_end),
        checked_at: date(row.checked_at),
        next_index: nonnegativeInteger(row, "next_index"),
        last_completed_at: row.last_completed_at === null ? null : date(row.last_completed_at),
        verified_through: row.verified_through === null ? null : date(row.verified_through),
        complete: row.complete,
        error,
    };
}

export async function nvdReconciliationStatus(store: Store, now: string) {
    const checkpoint = await readCheckpoint(store);

    return {
        schema_version: 1,
        source: ENDPOINT,
        checkpoint,
        fresh: !!checkpoint?.verified_through && checkpoint.verified_through <= now &&
            Date.parse(now) - Date.parse(checkpoint.verified_through) <= INTERVAL + HOUR,
    };
}

async function page(checkpoint: NvdCheckpoint, fetcher: Fetcher) {
    const params = new URLSearchParams({
        pubStartDate: checkpoint.window_start,
        pubEndDate: checkpoint.window_end,
        startIndex: String(checkpoint.next_index),
        resultsPerPage: String(PAGE_SIZE),
    });

    params.set("noRejected", "");

    const response = await fetcher(`${ENDPOINT}?${params}`, {
        headers: { Accept: "application/json" },
        redirect: "manual",
        signal: AbortSignal.timeout(12_000),
    });

    if (response.status !== 200) {
        await response.body?.cancel();
        throw new Error(`NVD HTTP ${response.status}`);
    }

    const result = object(JSON.parse(await boundedBody(response.body, LIMITS.feed)));
    const start = nonnegativeInteger(result, "startIndex");
    const count = nonnegativeInteger(result, "resultsPerPage");
    const total = nonnegativeInteger(result, "totalResults");

    if (start !== checkpoint.next_index || count > PAGE_SIZE || !Array.isArray(result.vulnerabilities) ||
        result.vulnerabilities.length !== count || count !== Math.min(PAGE_SIZE, Math.max(0, total - start))) {
        throw new Error("inconsistent NVD page");
    }

    const ids = new Set<string>();

    for (const row of result.vulnerabilities) {
        const cve = object(object(row).cve);
        const id = cveId(cve.id);
        const published = date(cve.published);

        if (ids.has(id) || published < checkpoint.window_start || published > checkpoint.window_end) {
            throw new Error("invalid NVD publication entry");
        }

        ids.add(id);
    }

    return { ids: [...ids], nextIndex: start + count, complete: start + count >= total };
}

async function missingRecords(store: Store, ids: string[]) {
    if (!ids.length) return [];

    const known = await store.sql.all<{ id: string }>(
        `SELECT id FROM source_record WHERE supported=1 AND id IN (${ids.map(() => "?").join(",")})`,
        ids,
    );

    const present = new Set(known.map(row => row.id));

    return ids.filter(id => !present.has(id));
}

async function verifiedRecords(ids: string[], fetcher: Fetcher, now: string) {
    const verified: { id: string; raw: string }[] = [];

    await ingestCveGroups(ids.slice(0, VERIFY_LIMIT).map(id => ({ id })), async ({ id }) => {
        try {
            const response = await fetcher(cveServicesUrl(id), { redirect: "manual", signal: AbortSignal.timeout(5_000) });

            if (!response.ok) {
                await response.body?.cancel();

                return;
            }

            const raw = await boundedBody(response.body, LIMITS.cveRecord);
            const record = parseCve(raw, id);

            if (record.supported && record.modified <= now) verified.push({ id, raw });
        } catch {
            // NVD identifies missing IDs. Only a verified CVE Program record can fill a gap.
            return;
        }
    });

    return verified;
}

async function recoverMissing(store: Store, ids: string[], fetcher: Fetcher, now: string) {
    const missing = await missingRecords(store, ids);

    if (missing.length === 0) return true;

    const records = await verifiedRecords(missing, fetcher, now);

    if (records.length === 0) return false;

    const owner = crypto.randomUUID();

    if (!(await store.lease("cve", owner, now))) return false;

    try {
        const stillMissing = new Set(await missingRecords(store, records.map(record => record.id)));
        const writer = store.writer("cve", owner);

        for (const { id, raw } of records) {
            if (stillMissing.has(id)) await writer.cve(raw, now, id, cveServicesUrl(id));
        }
    } finally {
        await store.release("cve", owner);
    }

    return (await missingRecords(store, missing)).length === 0;
}

export async function reconcileNvd(store: Store, fetcher: Fetcher, scheduledTime: number, now = new Date().toISOString()) {
    const owner = crypto.randomUUID();

    if (!(await store.lease(LEASE, owner, now))) return;

    try {
        const previous = await readCheckpoint(store);
        const scheduled = new Date(scheduledTime).toISOString();

        if (previous && (scheduled <= previous.checked_at ||
            (previous.complete && scheduledTime < Date.parse(previous.window_end) + INTERVAL))) return;

        const checkpoint: NvdCheckpoint = previous && !previous.complete ? previous : {
            window_start: new Date(previous ? Date.parse(previous.window_end) - HOUR : scheduledTime - 4 * HOUR).toISOString(),
            window_end: new Date(Math.min(scheduledTime, previous ? Date.parse(previous.window_end) + 3 * HOUR : scheduledTime)).toISOString(),
            checked_at: scheduled,
            next_index: 0,
            last_completed_at: previous?.last_completed_at ?? null,
            verified_through: previous?.verified_through ?? null,
            complete: false,
            error: null,
        };

        checkpoint.checked_at = scheduled;
        checkpoint.error = null;

        const result = await page(checkpoint, fetcher).catch(() => null);

        if (!result) {
            checkpoint.error = "upstream_unavailable";
        } else if (!(await recoverMissing(store, result.ids, fetcher, now))) {
            checkpoint.error = "verification_pending";
        } else {
            checkpoint.next_index = result.nextIndex;
            checkpoint.complete = result.complete;

            if (result.complete) {
                checkpoint.last_completed_at = now;
                checkpoint.verified_through = checkpoint.window_end;
            }
        }

        await store.raw.put(STATE_KEY, JSON.stringify(checkpoint));
        console.info(JSON.stringify({ event: "nvd_reconciliation", ...checkpoint }));
    } finally {
        await store.release(LEASE, owner);
    }
}
