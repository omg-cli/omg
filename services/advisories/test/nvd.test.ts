import { Database } from "bun:sqlite";
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { URL as NodeURL } from "node:url";
import { handle } from "../src/service";
import { reconcileNvd, nvdReconciliationStatus } from "../src/nvd";
import { Store, type Command, type Sql } from "../src/storage";

const now = "2026-11-30T19:33:00.000Z";

const fiveMinutesLater = "2026-11-30T19:38:00.000Z";

const tenMinutesLater = "2026-11-30T19:43:00.000Z";

const knownId = "CVE-2026-1234";

const missingId = "CVE-2026-1235";

const nvdOnlyId = "CVE-2026-1236";

function setup() {
    const db = new Database(":memory:");
    db.exec(readFileSync(new NodeURL("../migrations/0001_advisories.sql", import.meta.url), "utf8"));

    const sql: Sql = {
        first: async <T>(query: string, values: Command["values"] = []) => db.query<T, Command["values"]>(query).get(...values),
        all: async <T>(query: string, values: Command["values"] = []) => db.query<T, Command["values"]>(query).all(...values),
        batch: async (commands) => {
            db.transaction(() => {
                for (const command of commands) db.query(command.sql).run(...command.values);
            })();
        },
    };

    const objects = new Map<string, string>();

    const raw = {
        put: async (key: string, value: string) => { objects.set(key, value); },
        get: async (key: string) => {
            const value = objects.get(key);

            return value === undefined ? null : { text: async () => value };
        },
    };

    return { store: new Store(sql, raw, () => now), db };
}

function canonical(id: string) {
    return JSON.stringify({
        dataType: "CVE_RECORD",
        dataVersion: "5.2",
        cveMetadata: {
            cveId: id,
            state: "PUBLISHED",
            datePublished: "2026-11-30T18:20:00Z",
            dateUpdated: "2026-11-30T18:21:00Z",
        },
        containers: { cna: {} },
    });
}

function page(ids: string[], startIndex = 0, totalResults = ids.length) {
    return Response.json({
        startIndex,
        resultsPerPage: ids.length,
        totalResults,
        vulnerabilities: ids.map(id => ({ cve: { id, published: "2026-11-30T19:30:00.000" } })),
    });
}

test("NVD recovers official records, retains unverified gaps and never moves the publisher checkpoint", async () => {
    const { store, db } = setup();

    try {
        await store.cve(canonical(knownId), now, knownId);
        const original = await store.checkpoint("cve");
        const verified: string[] = [];
        let calls = 0;

        const fetcher = async (url: string, init?: RequestInit) => {
            const target = new URL(url);
            expect(init?.redirect).toBe("manual");

            if (target.hostname === "services.nvd.nist.gov") {
                calls++;
                expect(target.searchParams.get("pubStartDate")).toBe("2026-11-30T15:33:00.000Z");
                expect(target.searchParams.get("pubEndDate")).toBe(now);

                return page([knownId, missingId, nvdOnlyId]);
            }

            expect(target.hostname).toBe("cveawg.mitre.org");
            const id = target.pathname.split("/").at(-1) || "";
            verified.push(id);

            return new Response(canonical(id === nvdOnlyId && calls === 1 ? knownId : id));
        };

        await reconcileNvd(store, fetcher, Date.parse(now), now);
        expect(await store.checkpoint("cve")).toEqual(original);
        expect(await nvdReconciliationStatus(store, now)).toMatchObject({
            fresh: false,
            checkpoint: { error: "verification_pending", next_index: 0, verified_through: null },
        });
        const recovered = await store.sql.first("SELECT source_url FROM source_record WHERE id=?", [missingId]);
        expect(recovered).toEqual({ source_url: `https://cveawg.mitre.org/api/cve/${missingId}` });
        expect(await store.sql.first("SELECT id FROM source_record WHERE id=?", [nvdOnlyId])).toBeNull();

        await reconcileNvd(store, fetcher, Date.parse(now), now);
        await reconcileNvd(store, fetcher, Date.parse(fiveMinutesLater), fiveMinutesLater);
        await reconcileNvd(store, fetcher, Date.parse(tenMinutesLater), tenMinutesLater);
        expect(verified.sort()).toEqual([missingId, nvdOnlyId, nvdOnlyId]);
        expect(calls).toBe(2);
        expect(await store.checkpoint("cve")).toEqual(original);

        const status = await handle(new Request("https://advisories.example/v1/reconciliation/nvd"), store, undefined, tenMinutesLater);
        expect(status.headers.get("Cache-Control")).toBe("no-store");
        expect(await status.json()).toMatchObject({
            fresh: true,
            checkpoint: { error: null, next_index: 3, verified_through: now, complete: true },
        });
    } finally {
        db.close();
    }
});

test("NVD persists the exact page position through a failed request", async () => {
    const { store, db } = setup();

    try {
        const known = Array.from({ length: 100 }, (_, index) => `CVE-2026-${2000 + index}`);
        await store.cveBatch(known.slice(0, 50).map(id => ({ id, raw: canonical(id) })), now);
        await store.cveBatch(known.slice(50).map(id => ({ id, raw: canonical(id) })), now);

        await store.cve(canonical(knownId), now, knownId);

        const starts: string[] = [];

        const fetcher = async (url: string) => {
            const target = new URL(url);
            expect(target.hostname).toBe("services.nvd.nist.gov");
            const start = target.searchParams.get("startIndex") || "";
            starts.push(start);

            if (starts.length === 2) return new Response(null, { status: 429 });

            if (start === "0") return page(known, 0, 101);

            expect(target.searchParams.get("pubEndDate")).toBe(now);

            return page([knownId], 100, 101);
        };

        await reconcileNvd(store, fetcher, Date.parse(now), now);
        await reconcileNvd(store, fetcher, Date.parse(fiveMinutesLater), fiveMinutesLater);
        expect(await nvdReconciliationStatus(store, fiveMinutesLater)).toMatchObject({
            fresh: false,
            checkpoint: { complete: false, next_index: 100, error: "upstream_unavailable" },
        });

        await reconcileNvd(store, fetcher, Date.parse(tenMinutesLater), tenMinutesLater);
        expect(starts).toEqual(["0", "100", "100"]);
        expect(await nvdReconciliationStatus(store, tenMinutesLater)).toMatchObject({
            fresh: true,
            checkpoint: { complete: true, next_index: 101, error: null },
        });
    } finally {
        db.close();
    }
});
