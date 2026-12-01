import { test, expect } from "bun:test";
import { Database } from "bun:sqlite";
import { handle } from "../src/service";
import { Store, type Sql, type Command, type Checkpoint } from "../src/storage";
import { reconcilePublishedCves, refreshSource, refreshScheduledAdvisories, refresh, refreshCves, refreshSnapshot } from "../src/ingestion";
import { cveCommitFeed, cveDiscoveryFeed, kevMirror, scheduledPublisherFetcher } from "../src/publisher";
import {
    SOURCES,
    cveServicesUrl,
    cveUrl,
    parseCve,
    sha256,
    boundedBody,
    parseDelta,
    object,
} from "../src/domain";
const now = "2026-11-13T02:00:00.000Z";
const token = "test-ingest-token-at-least-32-characters";
function setup(counterMigration = true) {
    const db = new Database(":memory:");
    db.exec(
        require("fs").readFileSync(
            new URL("../migrations/0001_advisories.sql", import.meta.url),
            "utf8",
        ),
    );
    if (counterMigration)
        db.exec(
            require("fs").readFileSync(
                new URL("../migrations/0002_baseline_member_counter.sql", import.meta.url),
                "utf8",
            ),
        );
    db.exec(require("fs").readFileSync(new URL("../migrations/0006_baseline_publisher_proof.sql", import.meta.url), "utf8"));
    const sql: Sql = {
        first: async <T>(
            text: string,
            values: (string | number | null)[] = [],
        ) => db.query<T, (string | number | null)[]>(text).get(...values),
        all: async <T>(text: string, values: (string | number | null)[] = []) =>
            db.query<T, (string | number | null)[]>(text).all(...values),
        batch: async (commands: Command[]) => {
            db.transaction(() => {
                for (const command of commands)
                    db.query(command.sql).run(...command.values);
            })();
        },
    };
    const objects = new Map<string, string>();
    const raw = {
        put: async (key: string, value: string) => {
            objects.set(key, value);
        },
        get: async (key: string) => {
            const value = objects.get(key);
            return value === undefined ? null : { text: async () => value };
        },
    };
    return { store: new Store(sql, raw, () => now), objects, db };
}
function cve(
    state = "PUBLISHED",
    modified = "2026-11-12T00:00:00.000Z",
    schema = "5.2",
    id = "CVE-2026-1234",
) {
    return JSON.stringify({
        dataType: "CVE_RECORD",
        dataVersion: schema,
        cveMetadata: {
            cveId: id,
            state,
            dateUpdated: modified,
            datePublished: "2026-11-11T00:00:00Z",
        },
        containers: {
            cna: { title: "original" },
            adp: [{ providerMetadata: { shortName: "CVE" } }],
        },
    });
}
const arch = JSON.stringify([
    {
        name: "AVG-1",
        packages: ["foo"],
        status: "Vulnerable",
        severity: "High",
        type: "test",
        affected: "1:2-3",
        fixed: "1:2-4",
        issues: ["CVE-2026-1234"],
        advisories: [],
        ticket: null,
    },
]);
const req = (path: string, method = "GET", body?: string, auth?: string) =>
    new Request(`https://advisories.example${path}`, {
        method,
        body,
        headers: auth ? { authorization: `Bearer ${auth}` } : {},
    });
function gate() {
    let release: () => void = () => { throw new Error("gate not initialized"); };
    const blocked = new Promise<void>((resolve) => { release = resolve; });
    return { blocked, release: () => release() };
}

test("independent CVE imports use at most four concurrent fenced writes", async () => {
    const { store, db, objects } = setup();
    const started = gate(), finish = gate();
    let launched = 0, active = 0, peak = 0;
    const original = store.writer.bind(store);
    store.writer = (...args: Parameters<Store["writer"]>) => {
        const writer = original(...args), write = writer.cve.bind(writer);
        writer.cve = async (...values: Parameters<Store["cve"]>) => {
            launched++;
            active++;
            peak = Math.max(peak, active);
            started.release();
            try {
                await finish.blocked;
                await write(...values);
            } finally { active--; }
        };
        return writer;
    };
    const records = Array.from({ length: 8 }, (_, i) => cve("PUBLISHED", now, "5.2", `CVE-2026-${2000+i}`));
    const pending = handle(req("/internal/ingest", "POST", JSON.stringify({ source: "cve", records }), token), store, token, now);
    try {
        await started.blocked;
        expect(launched).toBe(4);
        finish.release();
        expect((await pending).status).toBe(200);
        expect(peak).toBe(4);
        expect(objects.size).toBe(8);
        expect(db.query("SELECT COUNT(*) AS count FROM source_record").get()).toEqual({ count: 8 });
        expect(db.query("SELECT COUNT(*) AS count FROM ingestion_lease").get()).toEqual({ count: 0 });
    } finally {
        finish.release();
        await Promise.allSettled([pending]);
        db.close();
    }
});

test("failed CVE groups drain started writes before releasing the lease", async () => {
    const { store, db } = setup();
    const started = gate(), fail = gate(), finish = gate();
    const writes: Promise<void>[] = [];
    const original = store.writer.bind(store);
    store.writer = (...args: Parameters<Store["writer"]>) => {
        const writer = original(...args), write = writer.cve.bind(writer);
        writer.cve = (...values: Parameters<Store["cve"]>) => {
            const pending = (async () => {
                if (parseCve(values[0]).id === "CVE-2026-2000") {
                    started.release();
                    await fail.blocked;
                    throw new Error("R2 failure");
                }
                await finish.blocked;
                await write(...values);
            })();
            writes.push(pending);
            return pending;
        };
        return writer;
    };
    const records = [2000, 2001].map((id) => cve("PUBLISHED", now, "5.2", `CVE-2026-${id}`));
    const pending = handle(req("/internal/ingest", "POST", JSON.stringify({ source: "cve", records }), token), store, token, now);
    try {
        await started.blocked;
        fail.release();
        await new Promise<void>((resolve) => setImmediate(resolve));
        expect(db.query("SELECT COUNT(*) AS count FROM ingestion_lease").get()).toEqual({ count: 1 });
        finish.release();
        expect((await pending).status).toBe(503);
        await Promise.allSettled(writes);
        expect(db.query("SELECT id FROM source_record").all()).toEqual([{ id: "CVE-2026-2001" }]);
        expect(db.query("SELECT COUNT(*) AS count FROM ingestion_lease").get()).toEqual({ count: 0 });
    } finally {
        fail.release(); finish.release();
        await Promise.allSettled([pending, ...writes]);
        db.close();
    }
});

test("concurrent imports preserve serial revision checks for each CVE identity", async () => {
    const { store, db } = setup();
    const active = new Set<string>();
    let overlap = false;
    const original = store.writer.bind(store);
    store.writer = (...args: Parameters<Store["writer"]>) => {
        const writer = original(...args), write = writer.cve.bind(writer);
        writer.cve = async (...values: Parameters<Store["cve"]>) => {
            const id = parseCve(values[0]).id;
            overlap ||= active.has(id);
            active.add(id);
            try { await write(...values); }
            finally { active.delete(id); }
        };
        return writer;
    };
    const records = [2000, 2001].map((id) => cve("PUBLISHED", "2026-11-12T00:00:00Z", "5.2", `CVE-2026-${id}`));
    records.push(...[2000, 2001].map((id) => cve("REJECTED", now, "5.2", `CVE-2026-${id}`)), ...records);
    try {
        const response = await handle(req("/internal/ingest", "POST", JSON.stringify({ source: "cve", records }), token), store, token, now);
        expect(response.status).toBe(200);
        expect(overlap).toBe(false);
        expect(db.query("SELECT id,state FROM cve ORDER BY id").all()).toEqual([
            { id: "CVE-2026-2000", state: "REJECTED" }, { id: "CVE-2026-2001", state: "REJECTED" },
        ]);
    } finally { db.close(); }
});

test("conflicting equal revisions still refuse within a concurrent import", async () => {
    const { store, db } = setup();
    const original = cve();
    const records = [original, cve("PUBLISHED", now, "5.2", "CVE-2026-2000"),
        original.replace('"original"', '"different"')];
    try {
        const response = await handle(req("/internal/ingest", "POST", JSON.stringify({ source: "cve", records }), token), store, token, now);
        expect(response.status).toBe(503);
        expect(db.query("SELECT payload_sha256 FROM source_record WHERE id='CVE-2026-1234'").get())
            .toEqual({ payload_sha256: await sha256(original) });
        expect(db.query("SELECT COUNT(*) AS count FROM ingestion_lease").get()).toEqual({ count: 0 });
    } finally { db.close(); }
});

async function json(response: Response) {
    return object(await response.json());
}
test("public status is readable before bootstrap and never claims completeness", async () => {
    const { store, db } = setup();
    const response = await handle(req("/v1/status"), store, undefined, now);
    expect(response.status).toBe(200);
    expect((await json(response)).bootstrap_complete).toBe(false);
    db.close();
});
test("CNA and ADP survive ingest and rejected updates cannot be resurrected by old revisions", async () => {
    const { store, db } = setup();
    await store.cve(cve(), now);
    await store.cve(cve("REJECTED", now), now);
    await store.cve(cve(), now);
    const response = await handle(
        req("/v1/cves/CVE-2026-1234"),
        store,
        undefined,
        now,
    );
    const body = await json(response);
    expect(object(object(JSON.parse(String(body.payload_json))).cveMetadata).state).toBe("REJECTED");
    expect(object(JSON.parse(String(body.payload_json))).containers).toEqual(
        JSON.parse(cve()).containers,
    );
    db.close();
});
test("idempotent hashes do not rewrite objects and conflicting equal revisions fail closed", async () => {
    const { store, objects, db } = setup();
    await store.cve(cve(), now);
    await store.cve(cve(), now);
    expect(objects.size).toBe(1);
    await expect(store.cve(cve("REJECTED"), now)).rejects.toThrow(
        "conflicting",
    );
    db.close();
});
test("unknown schema is retained but cannot become complete on replay", async () => {
    const { store, db } = setup();
    await expect(store.cve(cve("PUBLISHED", now, "99"), now)).rejects.toThrow(
        "unsupported",
    );
    await expect(store.cve(cve("PUBLISHED", now, "99"), now)).rejects.toThrow(
        "unsupported",
    );
    expect(
        await store.sql.first<{ supported: number }>(
            "SELECT supported FROM source_record",
        ),
    ).toEqual({ supported: 0 });
    db.close();
});
test("raw persistence failure never commits an index pointer", async () => {
    const { store, db } = setup();
    const broken = new Store(store.sql, {
        get: store.raw.get,
        put: async () => {
            throw new Error("R2 failure");
        },
    });
    await expect(broken.cve(cve(), now)).rejects.toThrow("R2 failure");
    expect(await store.sql.first("SELECT * FROM cve")).toBe(null);
    db.close();
});
test("expired leases can be recovered and active leases prevent concurrent writers", async () => {
    const { store, db } = setup();
    expect(await store.lease("cve", "one", now)).toBe(true);
    expect(await store.lease("cve", "two", now)).toBe(false);
    expect(await store.lease("cve", "two", "2026-11-13T02:11:00.000Z")).toBe(
        true,
    );
    await store.release("cve", "one");
    expect(await store.lease("cve", "three", "2026-11-13T02:11:01.000Z")).toBe(
        false,
    );
    db.close();
});
test("public routes cannot mutate and private authorization happens before body parsing", async () => {
    const { store, objects, db } = setup();
    expect(
        (await handle(req("/v1/status", "POST", "bad"), store, token, now))
            .status,
    ).toBe(405);
    expect(
        (
            await handle(
                req("/internal/ingest", "POST", "bad"),
                store,
                token,
                now,
            )
        ).status,
    ).toBe(401);
    expect(
        (
            await handle(
                req(
                    "/internal/ingest",
                    "POST",
                    JSON.stringify({ source: "cve", records: [cve()] }),
                    token,
                ),
                store,
                token,
                now,
            )
        ).status,
    ).toBe(200);
    expect(objects.size).toBe(1);
    db.close();
});
test("oversize bodies cancel and CVE IDs and filenames must match", async () => {
    await expect(boundedBody(new Response("12345").body, 4)).rejects.toThrow(
        "exceeds",
    );
    expect(() => parseCve(cve(), "CVE-2026-9999")).toThrow("mismatch");
    expect(() =>
        parseDelta(
            JSON.stringify([
                {
                    fetchTime: now,
                    new: [
                        {
                            cveId: "CVE-2026-1234",
                            githubLink: "https://evil.test/x",
                            dateUpdated: now,
                        },
                    ],
                    updated: [],
                    error: [],
                    numberOfChanges: 1,
                },
            ]),
        ),
    ).toThrow("untrusted");
});
test("Arch envelope retains upstream issues and 304 revalidation updates freshness", async () => {
    const { store, db } = setup();
    await refreshSnapshot(
        store,
        "arch",
        async () => new Response(arch, { headers: { etag: '"1"' } }),
        now,
    );
    let response = await handle(
        req("/v1/arch/advisories"),
        store,
        undefined,
        now,
    );
    let body = await json(response);
    expect(body.complete).toBe(true);
    expect(JSON.parse(String(body.payload_json))).toEqual(JSON.parse(arch));
    expect(body.payload_sha256).toMatch(/^[a-f0-9]{64}$/);
    const later = "2026-11-13T03:00:00.000Z";
    response = await handle(
        req("/v1/arch/advisories"),
        store,
        undefined,
        later,
    );
    expect((await json(response)).complete).toBe(false);
    await refreshSnapshot(
        store,
        "arch",
        async (_url, init) => {
            expect(new Headers(init?.headers).get("if-none-match")).toBe('"1"');
            return new Response(null, { status: 304 });
        },
        later,
    );
    body = await json(
        await handle(req("/v1/arch/advisories"), store, undefined, later),
    );
    expect(body.complete).toBe(true);
    expect(body.fetched_at).toBe(now);
    db.close();
});
test("delta ingestion bounds independent downloads and writes to four CVEs", async () => {
    const { store, db } = setup();
    const started = gate(), finish = gate();
    const ids = Array.from({ length: 8 }, (_, index) => `CVE-2026-${3000 + index}`);
    const payloads = new Map(ids.map((id) => [cveUrl(id), cve("PUBLISHED", now, "5.2", id)]));
    const delta = JSON.stringify([{ fetchTime: now, numberOfChanges: ids.length,
        new: ids.map((id) => ({ cveId: id, githubLink: cveUrl(id), dateUpdated: now })),
        updated: [], error: [] }]);
    let active = 0, peak = 0, launched = 0;
    const pending = refreshCves(store, async (url) => {
        if (url === SOURCES.cve) return new Response(delta);
        const payload = payloads.get(url);
        if (payload === undefined) throw new Error("unexpected CVE URL");
        launched++; active++; peak = Math.max(peak, active); started.release();
        try {
            await finish.blocked;
            return new Response(payload);
        } finally { active--; }
    }, now, 8);
    try {
        await started.blocked;
        expect(launched).toBe(4);
        expect((await store.checkpoint("cve"))?.cursor).toBe(null);
        finish.release();
        await pending;
        expect(peak).toBe(4);
        expect(launched).toBe(8);
        expect(db.query("SELECT COUNT(*) AS count FROM source_record").get()).toEqual({ count: 8 });
        expect((await store.checkpoint("cve"))?.cursor).toBe(JSON.stringify({ event: now, offset: 8 }));
    } finally {
        finish.release();
        await Promise.allSettled([pending]);
        db.close();
    }
});

test("failed scheduled delta groups drain before releasing the writer lease or advancing the cursor", async () => {
    const { store, db } = setup();
    const started = gate(), fail = gate(), finish = gate();
    const ids = ["CVE-2026-3000", "CVE-2026-3001"];
    const delta = JSON.stringify([{ fetchTime: now, numberOfChanges: ids.length,
        new: ids.map((id) => ({ cveId: id, githubLink: cveUrl(id), dateUpdated: now })),
        updated: [], error: [] }]);
    const pending = refresh(store, async (url) => {
        if (url === SOURCES.arch) return new Response("[]");
        if (url === SOURCES.kev) return new Response(JSON.stringify({ catalogVersion: "2026.11.13", dateReleased: now, count: 0, vulnerabilities: [] }));
        if (url === SOURCES.cve) return new Response(delta);
        if (url === cveUrl("CVE-2026-3000")) {
            started.release();
            await fail.blocked;
            return new Response("unavailable", { status: 503 });
        }
        if (url !== cveUrl("CVE-2026-3001")) throw new Error("unexpected CVE URL");
        await finish.blocked;
        return new Response(cve("PUBLISHED", now, "5.2", "CVE-2026-3001"));
    }, now, 8);
    try {
        await started.blocked;
        fail.release();
        await new Promise<void>((resolve) => setImmediate(resolve));
        expect(await store.lease("cve", "probe", now)).toBe(false);
        expect((await store.checkpoint("cve"))?.cursor).toBe(null);
        finish.release();
        await pending;
        expect(db.query("SELECT id FROM source_record").all()).toEqual([{ id: "CVE-2026-3001" }]);
        expect((await store.checkpoint("cve"))?.cursor).toBe(null);
        expect((await store.checkpoint("cve"))?.error).toContain("503");
        expect(db.query("SELECT COUNT(*) AS count FROM ingestion_lease").get()).toEqual({ count: 0 });
        await refresh(store, async (url) => {
            if (url === SOURCES.arch) return new Response("[]");
            if (url === SOURCES.kev) return new Response(JSON.stringify({ catalogVersion: "2026.11.13", dateReleased: now, count: 0, vulnerabilities: [] }));
            if (url === SOURCES.cve) return new Response(delta);
            const id = ids.find((candidate) => cveUrl(candidate) === url);
            if (id === undefined) throw new Error("unexpected CVE URL");
            return new Response(cve("PUBLISHED", now, "5.2", id));
        }, now, 8);
        expect(db.query("SELECT COUNT(*) AS count FROM source_record").get()).toEqual({ count: 2 });
        expect((await store.checkpoint("cve"))?.cursor).toBe(JSON.stringify({ event: now, offset: 2 }));
        expect((await store.checkpoint("cve"))?.error).toBe(null);
    } finally {
        fail.release(); finish.release();
        await Promise.allSettled([pending]);
        await store.release("cve", "probe");
        db.close();
    }
});

test("repeated delta CVEs remain serial and an older publication cannot resurrect a rejection", async () => {
    const { store, db } = setup();
    const started = gate(), finish = gate();
    const id = "CVE-2026-3000";
    const delta = JSON.stringify(["2026-11-13T01:59:00.000Z", now].map((event) => ({
        fetchTime: event, numberOfChanges: 1,
        new: [], updated: [{ cveId: id, githubLink: cveUrl(id), dateUpdated: event }], error: [],
    })));
    let launched = 0;
    const pending = refreshCves(store, async (url) => {
        if (url === SOURCES.cve) return new Response(delta);
        if (url !== cveUrl(id)) throw new Error("unexpected CVE URL");
        launched++;
        if (launched === 1) {
            started.release();
            await finish.blocked;
            return new Response(cve("REJECTED", now, "5.2", id));
        }
        return new Response(cve("PUBLISHED", "2026-11-12T00:00:00.000Z", "5.2", id));
    }, now, 8);
    try {
        await started.blocked;
        expect(launched).toBe(1);
        finish.release();
        await pending;
        expect(launched).toBe(2);
        expect(db.query("SELECT id,state FROM source_record").all()).toEqual([{ id, state: "REJECTED" }]);
        expect((await store.checkpoint("cve"))?.cursor).toBe(JSON.stringify({ event: now, offset: 1 }));
    } finally {
        finish.release();
        await Promise.allSettled([pending]);
        db.close();
    }
});

test("delta checkpoint stays unchanged after a bounded batch fails and succeeds on replay", async () => {
    const { store, db } = setup();
    const delta = JSON.stringify([
        {
            fetchTime: now,
            numberOfChanges: 1,
            new: [
                {
                    cveId: "CVE-2026-1234",
                    githubLink: cveUrl("CVE-2026-1234"),
                    dateUpdated: now,
                },
            ],
            updated: [],
            error: [],
        },
    ]);
    await expect(
        refreshCves(
            store,
            async (url) =>
                url === SOURCES.cve
                    ? new Response(delta)
                    : new Response("failure", { status: 503 }),
            now,
        ),
    ).rejects.toThrow("503");
    expect((await store.checkpoint("cve"))?.cursor).toBe(null);
    await refreshCves(
        store,
        async (url) => new Response(url === SOURCES.cve ? delta : cve()),
        now,
    );
    const checkpoint = await store.checkpoint("cve");
    expect(checkpoint?.complete).toBe(1);
    expect(checkpoint?.bootstrap_complete).toBe(0);
    db.close();
});
test("incomplete baseline cannot finalize", async () => {
    const { store, db } = setup();
    const response = await handle(
        req(
            "/internal/baseline",
            "POST",
            JSON.stringify({
                digest: "a".repeat(64),
                baseline_at: now,
                accepted: 1,
                exhausted: true,
            }),
            token,
        ),
        store,
        token,
        now,
    );
    expect(response.status).toBe(400);
    expect((await store.checkpoint("cve"))?.bootstrap_complete).toBe(0);
    db.close();
});
test("baseline tracks imported members and catchup without claiming archive completeness", async () => {
    const { store, db } = setup();
    const digest = "b".repeat(64);
    const baseline = "2026-11-13T00:00:00.000Z";
    const start = () =>
        handle(
            req(
                "/internal/baseline/start",
                "POST",
                JSON.stringify({ digest, baseline_at: baseline }),
                token,
            ),
            store,
            token,
            now,
        );
    const started = await start();
    expect(started.status).toBe(200);
    const binding = await json(started);
    const imported = await handle(req("/internal/ingest", "POST", JSON.stringify({source:"cve",records:[cve()],baseline:binding}),token), store,token,now);
    expect(imported.status).toBe(200);
    const delta = JSON.stringify([
        {
            fetchTime: "2026-11-12T23:59:00.000Z",
            numberOfChanges: 1,
            new: [
                {
                    cveId: "CVE-2026-1234",
                    githubLink: cveUrl("CVE-2026-1234"),
                    dateUpdated: now,
                },
            ],
            updated: [],
            error: [],
        },
        {
            fetchTime: now,
            numberOfChanges: 1,
            new: [
                {
                    cveId: "CVE-2026-1234",
                    githubLink: cveUrl("CVE-2026-1234"),
                    dateUpdated: now,
                },
            ],
            updated: [],
            error: [],
        },
    ]);
    await refreshCves(
        store,
        async (url) => new Response(url === SOURCES.cve ? delta : cve()),
        now,
    );
    const cursor = (await store.checkpoint("cve"))?.cursor;
    expect((await start()).status).toBe(200);
    expect((await store.checkpoint("cve"))?.cursor).toBe(cursor);
    const finish = await handle(
        req(
            "/internal/baseline",
            "POST",
            JSON.stringify({
                digest,
                baseline_at: baseline,
                ...binding,
                accepted: 1,
                exhausted: true,
                finished_at: now,
            }),
            token,
        ),
        store,
        token,
        now,
    );
    expect(finish.status).toBe(200);
    expect((await store.checkpoint("cve"))?.bootstrap_complete).toBe(0);
    expect((await json(finish)).archive_verified).toBe(false);
    expect(
        await store.sql.first<{ accepted: number; exhausted: number }>(
            "SELECT accepted,exhausted FROM baseline_receipt",
        ),
    ).toEqual({ accepted: 1, exhausted: 1 });
    const replay = await handle(
        req("/internal/ingest", "POST", JSON.stringify({ source: "cve", records: [cve()], baseline: binding }), token),
        store,
        token,
        now,
    );
    expect(replay.status).toBe(200);
    expect(await store.sql.first<{ accepted: number; caught_up: number; completed_at: string | null }>(
        "SELECT accepted,caught_up,completed_at FROM baseline_receipt",
    )).toEqual({ accepted: 1, caught_up: 0, completed_at: null });
    db.close();
});
test("KEV annotation replacement removes withdrawn entries and rejects older catalogs", async () => {
    const { store, db } = setup();
    await store.cve(cve(), now);
    const catalog = (version: string, entries: unknown[]) =>
        JSON.stringify({
            catalogVersion: version,
            dateReleased: now,
            count: entries.length,
            vulnerabilities: entries,
        });
    await refreshSnapshot(
        store,
        "kev",
        async () =>
            new Response(
                catalog("2026.11.13", [
                    { cveID: "CVE-2026-1234", vendorProject: "fixture" },
                ]),
            ),
        now,
    );
    expect(
        (
            await json(
                await handle(
                    req("/v1/cves/CVE-2026-1234"),
                    store,
                    undefined,
                    now,
                ),
            )
        ).kev,
    ).toEqual({ cveID: "CVE-2026-1234", vendorProject: "fixture" });
    await refreshSnapshot(
        store,
        "kev",
        async () => new Response(catalog("2026.11.14", [])),
        now,
    );
    expect(
        (
            await json(
                await handle(
                    req("/v1/cves/CVE-2026-1234"),
                    store,
                    undefined,
                    now,
                ),
            )
        ).kev,
    ).toBe(null);
    await expect(
        refreshSnapshot(
            store,
            "kev",
            async () => new Response(catalog("2026.11.12", [])),
            now,
        ),
    ).rejects.toThrow("rollback");
    db.close();
});
test("upstream redirects are rejected with the Workers-supported manual redirect policy", async () => {
    const { store, db } = setup();
    await expect(
        refreshSnapshot(
            store,
            "arch",
            async (_url, init) => {
                expect(init?.redirect).toBe("manual");
                return new Response(null, {
                    status: 302,
                    headers: { location: "https://untrusted.example" },
                });
            },
            now,
        ),
    ).rejects.toThrow("302");
    expect((await store.checkpoint("arch"))?.object_key).toBe(null);
    db.close();
});
test("expired writer cannot overwrite snapshot after another owner commits", async () => {
    const { store, db } = setup();
    await store.lease("arch", "old", now);
    let deliver: (value: Response) => void = () => { throw new Error("not ready"); };
    const pending = new Promise<Response>((resolve) => { deliver = resolve; });
    const old = refreshSnapshot(store.writer("arch", "old"), "arch", async () => pending, now);
    await Bun.sleep(0);
    const later = "2026-11-13T02:11:00.000Z";
    await store.lease("arch", "new", later);
    await refreshSnapshot(store.writer("arch", "new"), "arch", async () => new Response(arch.replace("AVG-1", "AVG-2")), later);
    deliver(new Response(arch));
    await expect(old).rejects.toThrow("CHECK constraint failed");
    expect((await store.checkpoint("arch"))?.checked_at).toBe(later);
    db.close();
});
test("payload_json preserves exact wire bytes for independent SHA verification", async () => {
    const { store, db } = setup();
    const raw = JSON.stringify(JSON.parse(arch), null, 2) + "\n";
    await refreshSnapshot(store, "arch", async () => new Response(raw), now);
    const body = await json(await handle(req("/v1/arch/advisories"), store, undefined, now));
    expect(body.payload_json).toBe(raw);
    expect(await sha256(String(body.payload_json))).toBe(String(body.payload_sha256));
    db.close();
});
test("UTF8 BOM is rejected instead of silently changing hashed bytes", async () => {
    await expect(boundedBody(new Response(new Uint8Array([239,187,191,91,93])).body, 10)).rejects.toThrow("BOM");
});
test("inflated operator baseline receipt cannot certify unimported archive members", async () => {
    const { store, db } = setup();
    const digest = "c".repeat(64);
    const post = (path: string, payload: unknown) => handle(req(path, "POST", JSON.stringify(payload), token), store, token, now);
    const binding = await json(await post("/internal/baseline/start", { digest, baseline_at: now }));
    await store.sql.batch([{ sql: "UPDATE source_checkpoint SET complete=1,checked_at=?,cursor=? WHERE source='cve'", values:[now,JSON.stringify({event:now,offset:0})] }]);
    const result = await post("/internal/baseline", {...binding,digest, baseline_at:now, accepted:400000, exhausted:true, finished_at:now});
    expect(result.status).toBe(400);
    expect((await store.checkpoint("cve"))?.bootstrap_complete).toBe(0);
    db.close();
});
test("expired same-owner transaction rolls back all mutations using commit-time clock", async () => {
    const { store, db } = setup();
    let clock = now;
    const timed = new Store(store.sql, store.raw, () => clock);
    await timed.lease("cve", "one", now);
    const writer = timed.writer("cve", "one");
    clock = "2026-11-13T02:10:00.000Z";
    await expect(writer.sql.batch([
        {sql:"UPDATE source_checkpoint SET cursor='corrupt' WHERE source='cve'",values:[]},
        {sql:"UPDATE source_checkpoint SET error='stale failure',complete=0 WHERE source='cve'",values:[]},
    ])).rejects.toThrow("CHECK constraint failed");
    expect((await store.checkpoint("cve"))?.cursor).toBe(null);
    expect((await store.checkpoint("cve"))?.error).toBe(null);
    db.close();
});
test("stale KEV writer cannot delete annotations or record a stale error", async () => {
    const { store, db } = setup();
    await store.lease("kev", "old", now);
    const stale = store.writer("kev", "old");
    const later = "2026-11-13T02:11:00.000Z";
    await store.lease("kev", "new", later);
    const current = store.writer("kev", "new");
    await current.sql.batch([{sql:"INSERT INTO kev_annotation VALUES(?,?,?)",values:["CVE-2026-1234",'{}',"new"]}]);
    await expect(stale.sql.batch([
        {sql:"DELETE FROM kev_annotation",values:[]},
        {sql:"UPDATE source_checkpoint SET error='old failure',complete=0 WHERE source='kev'",values:[]},
    ])).rejects.toThrow("CHECK constraint failed");
    expect(await store.sql.first<{catalog_sha256:string}>("SELECT catalog_sha256 FROM kev_annotation")).toEqual({catalog_sha256:"new"});
    expect((await store.checkpoint("kev"))?.error).toBe(null);
    db.close();
});
test("baseline resume is bound to database instance, endpoint and distinct server-counted members", async () => {
    const {store,db} = setup();
    const other = setup();
    const digest = "d".repeat(64);
    const post = (path:string,payload:unknown, target=store, host="advisories.example") => handle(new Request(`https://${host}${path}`,{method:"POST",headers:{authorization:`Bearer ${token}`},body:JSON.stringify(payload)}),target,token,now);
    const binding = await json(await post("/internal/baseline/start",{digest,baseline_at:now}));
    expect((await post("/internal/baseline/start",{...binding,baseline_at:now},other.store)).status).toBe(400);
    expect((await post("/internal/baseline/start",{...binding,baseline_at:now},store,"other.example")).status).toBe(400);
    expect((await post("/internal/ingest",{source:"cve",records:[cve(),cve()],baseline:binding})).status).toBe(200);
    expect(await store.sql.first<{count:number}>("SELECT COUNT(*) AS count FROM baseline_member")).toEqual({count:1});
    expect((await post("/internal/ingest",{source:"cve",records:[cve()],baseline:{...binding,session_id:"wrong"}})).status).toBe(400);
    expect((await store.checkpoint("cve"))?.bootstrap_complete).toBe(0);
    db.close(); other.db.close();
});
test("counter migration reconciles existing members and enforces atomic append-only counting", async () => {
    const { store, db } = setup(false);
    try {
        await store.sql.batch([
            {
                sql: "INSERT INTO baseline_receipt(digest,instance_id,session_id,endpoint,baseline_at,accepted,exhausted) VALUES(?,?,?,?,?,?,0)",
                values: ["e".repeat(64), "fixture-instance", "fixture-session", "https://advisories.example", now, 99],
            },
            {
                sql: "INSERT INTO baseline_member VALUES(?,?,?)",
                values: ["fixture-session", "CVE-2026-1234", "first"],
            },
            {
                sql: "INSERT INTO baseline_member VALUES(?,?,?)",
                values: ["fixture-session", "CVE-2026-1235", "second"],
            },
        ]);
        db.exec(require("fs").readFileSync(new URL("../migrations/0002_baseline_member_counter.sql", import.meta.url), "utf8"));
        const count = () => store.sql.first<{ accepted: number }>("SELECT accepted FROM baseline_receipt");
        expect(await count()).toEqual({ accepted: 2 });
        const insert = {
            sql: "INSERT INTO baseline_member VALUES(?,?,?) ON CONFLICT(session_id,cve_id) DO NOTHING",
            values: ["fixture-session", "CVE-2026-1236", "third"],
        };
        await store.sql.batch([insert]);
        await store.sql.batch([insert]);
        expect(await count()).toEqual({ accepted: 3 });
        await expect(store.sql.batch([{
            sql: "UPDATE baseline_member SET payload_sha256='changed'",
            values: [],
        }])).rejects.toThrow("append-only");
        await expect(store.sql.batch([{
            sql: "DELETE FROM baseline_member",
            values: [],
        }])).rejects.toThrow("append-only");
        await expect(store.sql.batch([
            { ...insert, values: ["fixture-session", "CVE-2026-1237", "rollback"] },
            { sql: "INSERT INTO missing_table VALUES(1)", values: [] },
        ])).rejects.toThrow("missing_table");
        expect(await count()).toEqual({ accepted: 3 });
        expect(await store.sql.first<{ count: number }>("SELECT COUNT(*) AS count FROM baseline_member")).toEqual({ count: 3 });
    } finally {
        db.close();
    }
});
test("baseline finalization rejects a maintained counter that differs from actual membership", async () => {
    const { store, db } = setup();
    try {
        const post = (path: string, payload: unknown) => handle(
            req(path, "POST", JSON.stringify(payload), token), store, token, now,
        );
        const binding = await json(await post("/internal/baseline/start", {
            digest: "f".repeat(64), baseline_at: now,
        }));
        expect((await post("/internal/ingest", {
            source: "cve", records: [cve()], baseline: binding,
        })).status).toBe(200);
        await store.sql.batch([
            { sql: "UPDATE baseline_receipt SET accepted=2", values: [] },
            {
                sql: "UPDATE source_checkpoint SET complete=1,checked_at=?,cursor=? WHERE source='cve'",
                values: [now, JSON.stringify({ event: now, offset: 0 })],
            },
        ]);
        const response = await post("/internal/baseline", {
            ...binding, baseline_at: now, finished_at: now, accepted: 1, exhausted: true,
        });
        expect(response.status).toBe(400);
        expect((await store.checkpoint("cve"))?.bootstrap_complete).toBe(0);
        expect(await store.sql.first<{ caught_up: number }>("SELECT caught_up FROM baseline_receipt")).toEqual({ caught_up: 0 });
    } finally {
        db.close();
    }
});

function largeCveFixture(id = "CVE-2026-1234", bytes = 2_402_038): string {
    const description = {lang: "en", value: "Generated structured CNA/ADP fixture; preserve UTF8 é and raw whitespace."};
    const payload = {
        dataType: "CVE_RECORD", dataVersion: "5.2",
        cveMetadata: {cveId: id, state: "PUBLISHED", dateUpdated: "2026-11-13T02:00:00.000Z", datePublished: "2026-11-11T00:00:00Z"},
        containers: {
            cna: {
                providerMetadata: {orgId: "00000000-0000-4000-8000-000000000001", shortName: "fixture-CNA"},
                descriptions: [description],
                affected: [{vendor: "fixture-vendor", product: "fixture-product", defaultStatus: "unaffected",
                    versions: Array.from({length: 11_000}, (_, index) => ({version: `${index}.0.0`, status: "affected", lessThan: `${index + 1}.0.0`, versionType: "semver"}))}],
            },
            adp: [{providerMetadata: {orgId: "00000000-0000-4000-8000-000000000002", shortName: "fixture-ADP"},
                affected: Array.from({length: 1_600}, (_, index) => ({vendor: `vendor-${index}`, product: `product-${index}`, versions: [{version: `${index}.1`, status: "affected"}]}))}],
        },
    };
    const encode = () => `\n${JSON.stringify(payload, null, 2)}\n`;
    const padding = bytes - Buffer.byteLength(encode());
    if (padding < 0) throw new Error("large CVE fixture structure exceeds requested byte size");
    description.value += "x".repeat(padding);
    const raw = encode();
    if (Buffer.byteLength(raw) !== bytes) throw new Error("large CVE fixture byte size mismatch");
    return raw;
}

test("CVE raw allowance and caller-supplied body bounds remain independent of encoded request limits", async () => {
    const {LIMITS} = await import("../src/domain");
    const raw = largeCveFixture("CVE-2026-1234", 3 * 1024 ** 2);
    expect(parseCve(raw).supported).toBe(true);
    expect(() => parseCve(`${raw} `)).toThrow("record exceeds limit");
    expect(LIMITS.batch).toBe(4 * 1024 ** 2);
    expect(LIMITS.records).toBe(8);
    await expect(boundedBody(new Response("x".repeat(1024 ** 2 + 1)).body, 1024 ** 2)).rejects.toThrow("exceeds");
    const {store, db, objects} = setup();
    try {
        const body = JSON.stringify({source: "cve", records: [largeCveFixture()], padding: "x".repeat(2 * 1024 ** 2)});
        expect(Buffer.byteLength(body)).toBeGreaterThan(LIMITS.batch);
        const response = await handle(req("/internal/ingest", "POST", body, token), store, token, now);
        expect(response.status).toBe(400);
        expect(await store.sql.first("SELECT * FROM source_record")).toBe(null);
        expect(objects.size).toBe(0);
    } finally {
        db.close();
    }
});

test("official delta fetching accepts large CVE records and preserves checkpoint and pointer safety on failures", async () => {
    const raw = largeCveFixture();
    const oversized = largeCveFixture("CVE-2026-1234", 3 * 1024 ** 2 + 1);
    const delta = JSON.stringify([{fetchTime: now, numberOfChanges: 1,
        new: [{cveId: "CVE-2026-1234", githubLink: cveUrl("CVE-2026-1234"), dateUpdated: now}], updated: [], error: []}]);
    const {store, db, objects} = setup();
    try {
        const before = await store.checkpoint("cve");
        await expect(refreshCves(store, async (url) => new Response(url === SOURCES.cve ? delta : oversized), now)).rejects.toThrow("exceeds");
        expect(await store.checkpoint("cve")).toEqual(before);
        expect(await store.sql.first("SELECT * FROM cve")).toBe(null);
        expect(objects.size).toBe(0);
        await refreshCves(store, async (url) => new Response(url === SOURCES.cve ? delta : raw), now);
        const response = await handle(req("/v1/cves/CVE-2026-1234"), store, undefined, now);
        expect(response.status).toBe(200);
        const body = await json(response);
        expect(body.payload_json).toBe(raw);
        expect(object(body.provenance).payload_sha256).toBe(await sha256(raw));
        expect((await store.checkpoint("cve"))?.complete).toBe(1);
        const rejected = setup();
        try {
            const broken = new Store(rejected.store.sql, {get: rejected.store.raw.get, put: async () => {throw new Error("R2 large-record failure");}});
            await expect(broken.cve(raw, now)).rejects.toThrow("R2 large-record failure");
            expect(await rejected.store.sql.first("SELECT * FROM source_record")).toBe(null);
            expect(await rejected.store.sql.first("SELECT * FROM cve")).toBe(null);
            const failedSql: Sql = {...rejected.store.sql, batch: async () => {throw new Error("D1 large-record failure");}};
            const failedIndex = new Store(failedSql, rejected.store.raw);
            await expect(failedIndex.cve(raw, now)).rejects.toThrow("D1 large-record failure");
            expect(await rejected.store.sql.first("SELECT * FROM source_record")).toBe(null);
            expect(await rejected.store.sql.first("SELECT * FROM cve")).toBe(null);
            expect([...rejected.objects.values()]).toEqual([raw]);
        } finally {
            rejected.db.close();
        }
    } finally {
        db.close();
    }
});


test("authenticated ingestion failures retain bounded redacted platform diagnostics", async () => {
    const fixture = setup();
    const jobToken = `ghs_12345_fixture.header-${"a".repeat(475)}.signature_fixture`;
    const logs: unknown[][] = [];
    const original = console.error;
    console.error = (...parts: unknown[]) => { logs.push(parts); };
    try {
        const failing = new Store({ ...fixture.store.sql, batch: async () => {
            throw new Error(`D1_ERROR: platform request failed ${token} ${jobToken} ${"x".repeat(1000)}`, {cause:new Error("database operation budget exceeded")});
        } }, fixture.store.raw, () => now);
        const response = await handle(new Request("https://advisories.example/internal/ingest", {method:"POST",headers:{authorization:`Bearer ${token}`,"content-type":"application/json"},body:JSON.stringify({source:"cve",records:[cve()]})}), failing, token, now);
        expect(response.status).toBe(503);
        expect(logs).toHaveLength(1);
        const encoded = JSON.stringify(logs);
        expect(encoded).toContain("D1_ERROR");
        expect(encoded).toContain("database operation budget exceeded");
        expect(encoded).not.toContain(token);
        expect(encoded).not.toContain(".header-");
        expect(encoded.length).toBeLessThan(1200);
    } finally { console.error = original; fixture.db.close(); }
});


function refreshRequest(body:unknown={},credential=token) {
    return new Request("https://advisories.example/internal/cve-refresh",{method:"POST",headers:{authorization:`Bearer ${credential}`,"content-type":"application/json"},body:JSON.stringify(body)});
}
test("private CVE catchup authenticates before parsing and refuses caller source or budget",async()=>{
    const {store,db}=setup();try{
        let fetched=0;
        const fetcher=async()=>{fetched++;throw new Error("unexpected source");};
        const denied=await handle(new Request("https://advisories.example/internal/cve-refresh",{method:"POST",headers:{authorization:"Bearer wrong"},body:"invalid JSON"}),store,token,now,fetcher);
        expect(denied.status).toBe(401);
        expect((await handle(refreshRequest({url:"https://attacker.example",batch_size:999}),store,token,now,fetcher)).status).toBe(400);
        expect(fetched).toBe(0);
    }finally{db.close();}
});
test("private CVE catchup advances fixed 32-record delta batches without fabricating bootstrap",async()=>{
    const {store,db}=setup();try{
        const ids=Array.from({length:33},(_,index)=>`CVE-2026-${7000+index}`);
        const delta=JSON.stringify([{fetchTime:now,numberOfChanges:33,new:ids.map(id=>({cveId:id,githubLink:cveUrl(id),dateUpdated:now})),updated:[],error:[]}]);
        let active=0,peak=0;
        const fetcher=async(url:string)=>{
            if(url===SOURCES.cve)return new Response(delta);
            const id=ids.find(id=>cveUrl(id)===url);
            if(!id)throw new Error("unexpected source");
            active++;peak=Math.max(peak,active);
            await Bun.sleep(1);active--;
            return new Response(cve("PUBLISHED",now,"5.2",id));
        };
        const first=await handle(refreshRequest(),store,token,now,fetcher);
        expect(first.status).toBe(200);
        expect(await first.json()).toMatchObject({source:"cve",complete:false,bootstrap_complete:false,cursor:JSON.stringify({event:now,offset:32})});
        const pending = await handle(req("/v1/status"), store, token, now);
        expect(await pending.json()).toMatchObject({
            cve_delta: { state: "catching_up", completed_through: null, completed_offset: null, cursor_event: now, cursor_offset: 32 },
        });
        expect(db.query("SELECT COUNT(*) count FROM source_record").get()).toEqual({count:32});
        const second=await handle(refreshRequest(),store,token,now,fetcher);
        expect(second.status).toBe(200);
        expect(await second.json()).toMatchObject({complete:true,bootstrap_complete:false,cursor:JSON.stringify({event:now,offset:33})});
        const current = await handle(req("/v1/status"), store, token, now);
        expect(await current.json()).toMatchObject({
            bootstrap_complete: false,
            cve_delta: { state: "caught_up", completed_through: now, completed_offset: 33, cursor_event: now, cursor_offset: 33 },
        });
        expect(db.query("SELECT COUNT(*) count FROM source_record").get()).toEqual({count:33});
        expect(peak).toBe(4);expect(active).toBe(0);
        expect(db.query("SELECT COUNT(*) count FROM ingestion_lease").get()).toEqual({count:0});

        const later = "2026-11-13T02:05:00.000Z";
        const laterIds = ["CVE-2026-8000", "CVE-2026-8001"];

        const extended = JSON.stringify([
            ...JSON.parse(delta),
            { fetchTime: later, numberOfChanges: 2, new: laterIds.map(id => ({
                cveId: id, githubLink: cveUrl(id), dateUpdated: later,
            })), updated: [], error: [] },
        ]);

        const nextFeed = async (url: string) => {
            if (url === SOURCES.cve) return new Response(extended);
            const id = laterIds.find(candidate => cveUrl(candidate) === url);

            if (!id) throw new Error("unexpected source");

            return new Response(cve("PUBLISHED", later, "5.2", id));
        };
        await refreshCves(store, nextFeed, later, 1);
        const nextPending = await handle(req("/v1/status"), store, token, later);
        expect(await nextPending.json()).toMatchObject({
            cve_delta: { state: "catching_up", completed_through: now, completed_offset: 33, cursor_event: later, cursor_offset: 1 },
        });
    }finally{db.close();}
});
test("private CVE catchup respects active owners and fences expired writes",async()=>{
    const {store,db}=setup();try{
        let fetched=0;
        await store.lease("cve","existing-owner",now);
        expect((await handle(refreshRequest(),store,token,now,async()=>{fetched++;return new Response("[]");})).status).toBe(409);
        expect(fetched).toBe(0);
        await store.release("cve","existing-owner");
        let clock=now;
        const guarded=new Store(store.sql,store.raw,()=>clock);
        const id="CVE-2026-7333",delta=JSON.stringify([{fetchTime:now,numberOfChanges:1,new:[{cveId:id,githubLink:cveUrl(id),dateUpdated:now}],updated:[],error:[]}]);
        const response=await handle(refreshRequest(),guarded,token,now,async(url)=>{
            if(url===SOURCES.cve)return new Response(delta);
            expect(url).toBe(cveUrl(id));clock="2026-11-13T02:11:00.000Z";
            return new Response(cve("PUBLISHED",now,"5.2",id));
        });
        expect(response.status).toBe(503);
        expect((await store.checkpoint("cve"))?.cursor).toBe(null);
        expect(db.query("SELECT COUNT(*) count FROM source_record").get()).toEqual({count:0});
        expect(db.query("SELECT COUNT(*) count FROM ingestion_lease").get()).toEqual({count:0});
    }finally{db.close();}
});

test("a failed catch-up page preserves the last 128 admitted changes", async () => {
    const { db, store } = setup();
    const ids = Array.from({ length: 132 }, (_, index) => `CVE-2026-${4000 + index}`);

    const delta = JSON.stringify([{
        fetchTime: now, numberOfChanges: ids.length,
        new: ids.map((id) => ({ cveId: id, githubLink: cveUrl(id), dateUpdated: now })),
        updated: [], error: [],
    }]);

    const idByUrl = new Map(ids.map((id) => [cveUrl(id), id]));
    const requests: string[] = [];
    let failSecondPage = true;

    const retrieve = async (url: string) => {
        if (url === SOURCES.cve) return new Response(delta);
        const id = idByUrl.get(url);

        if (!id) throw new Error("unexpected CVE URL");
        requests.push(id);

        if (id === "CVE-2026-4128" && failSecondPage) return new Response(null, { status: 503 });

        return new Response(cve("PUBLISHED", now, "5.2", id));
    };

    try {
        await refreshSource(store, "cve", retrieve, now, 512);

        expect((await store.checkpoint("cve"))?.cursor).toBe(JSON.stringify({ event: now, offset: 128 }));
        expect((await store.checkpoint("cve"))?.revision).toBeNull();
        expect((await store.checkpoint("cve"))?.error).toContain("503");

        requests.length = 0;
        failSecondPage = false;
        await refreshSource(store, "cve", retrieve, now, 512);

        expect(requests).toEqual(ids.slice(128));
        expect((await store.checkpoint("cve"))?.cursor).toBe(JSON.stringify({ event: now, offset: 132 }));
        expect((await store.checkpoint("cve"))?.revision).toBe(JSON.stringify({ event: now, offset: 132 }));
        expect(db.query("SELECT COUNT(*) AS count FROM source_record").get()).toEqual({ count: 132 });
    } finally {
        db.close();
    }
});

test("refreshes CVEs every minute and keeps Arch and KEV on their five-minute cadence", async () => {
    const { db, store } = setup();
    const seen: string[] = [];

    const fetcher = async (url: string) => {
        seen.push(url);

        if (url === cveDiscoveryFeed) return new Response("<feed></feed>");

        if (url === SOURCES.arch) return new Response("[]");

        if (url === SOURCES.kev)
            return new Response(JSON.stringify({ catalogVersion: "2026.11.13", dateReleased: now, count: 0, vulnerabilities: [] }));

        if (url === SOURCES.cve)
            return new Response(JSON.stringify([{
                fetchTime: now, numberOfChanges: 1,
                new: [{ cveId: "CVE-2026-5000", githubLink: cveUrl("CVE-2026-5000"), dateUpdated: now }],
                updated: [], error: [],
            }]));

        if (url === cveUrl("CVE-2026-5000")) return new Response(cve("PUBLISHED", now, "5.2", "CVE-2026-5000"));

        throw new Error("unexpected scheduled CVE source");
    };

    try {
        await refreshScheduledAdvisories(store, fetcher, Date.parse("2026-11-30T16:01:00Z"), 32);
        expect(seen).toEqual([SOURCES.cve, cveUrl("CVE-2026-5000")]);
        seen.length = 0;

        await refreshScheduledAdvisories(store, fetcher, Date.parse("2026-11-30T16:05:00Z"), 32);
        expect(seen).toEqual([SOURCES.cve, SOURCES.arch, SOURCES.kev, cveDiscoveryFeed]);
    } finally {
        db.close();
    }
});

test("pins scheduled CVE manifests and record reads to the same publisher commit", async () => {
    const gitSha = "a".repeat(40);
    const id = "CVE-2026-1234";
    const seen: string[] = [];

    const fetcher = scheduledPublisherFetcher(async url => {
        seen.push(url);

        if (url === cveCommitFeed) {
            return new Response('<feed><entry><id>tag:github.com,2008:Grit::Commit/' + gitSha + '</id></entry></feed>');
        }

        return new Response(null, { status: 200 });
    });

    await fetcher(SOURCES.cve);
    await fetcher(cveUrl(id));
    expect(seen).toEqual([
        cveCommitFeed,
        SOURCES.cve.replace("/main/cves/", "/" + gitSha + "/cves/"),
        cveUrl(id).replace("/main/cves/", "/" + gitSha + "/cves/"),
    ]);
});

test("uses CISA's official mirror without retaining its validator for the primary", async () => {
    const { store, db } = setup();

    try {
        const seen: string[] = [];
        await refreshSnapshot(store, "kev", async url => {
            seen.push(url);

            if (url === SOURCES.kev) return new Response(null, { status: 503 });

            return Response.json(
                { catalogVersion: "2026.11.13", dateReleased: now, count: 1, vulnerabilities: [{ cveID: "CVE-2026-1234" }] },
                { headers: { ETag: '"mirror"' } },
            );
        }, now);
        expect(seen).toEqual([SOURCES.kev, kevMirror]);
        expect(await store.checkpoint("kev")).toMatchObject({ complete: 1, etag: null, revision: "2026.11.13" });
        expect(db.query("SELECT cve_id FROM kev_annotation").get()).toEqual({ cve_id: "CVE-2026-1234" });
    } finally {
        db.close();
    }
});

test("independent discovery stores official records without certifying the primary watermark", async () => {
    const { store, db } = setup();
    const id = "CVE-2026-1234";
    const recovery = cveServicesUrl(id);
    const original = cve("PUBLISHED", now);

    try {
        await reconcilePublishedCves(store, async (url, init) => {
            if (url === cveDiscoveryFeed) {
                expect(new Headers(init?.headers).get("User-Agent")).toContain("https://getomg.dev/security/");

                return new Response('<feed><entry><id>https://vulnerability.circl.lu/vuln/cve-2026-1234</id><updated>' + now + '</updated></entry></feed>');
            }

            expect(url).toBe(recovery);

            return new Response(original);
        }, now);
        const stored = db.query("SELECT source_url,payload_sha256 FROM source_record WHERE id=?").get(id);
        expect(stored).toEqual({ source_url: recovery, payload_sha256: await sha256(original) });
        expect(await store.checkpoint("cve")).toMatchObject({ cursor: null, revision: null, complete: 0 });
        const formattedCopy = JSON.stringify(JSON.parse(original), null, 2);
        await store.cve(formattedCopy, now, id);
        await store.cveBatch([{ id, raw: formattedCopy }], now);
        expect(db.query("SELECT source_url,payload_sha256 FROM source_record WHERE id=?").get(id)).toEqual(stored);
        await expect(store.cve(original.replace('"original"', '"conflict"'), now, id))
            .rejects.toThrow("conflicting equal CVE revision");
    } finally {
        db.close();
    }
});

test("direct CVE fallback rejects an older revision before advancing the primary cursor", async () => {
    const { store, db } = setup();
    const id = "CVE-2026-1234";
    let direct = cve();

    const delta = [{
        fetchTime: now,
        numberOfChanges: 1,
        new: [{ cveId: id, githubLink: cveUrl(id), dateUpdated: now }],
        updated: [],
        error: [],
    }];

    const fetcher = async (url: string) => {
        if (url === SOURCES.cve) return Response.json(delta);

        if (url === cveUrl(id)) return new Response(null, { status: 404 });
        expect(url).toBe(cveServicesUrl(id));

        return new Response(direct);
    };

    try {
        await expect(refreshCves(store, fetcher, now)).rejects.toThrow("required published revision");
        expect(await store.checkpoint("cve")).toMatchObject({ revision: null, cursor: null });
        direct = cve("REJECTED", now);
        await refreshCves(store, fetcher, now);
        expect(await store.checkpoint("cve")).toMatchObject({ complete: 1 });
        expect(db.query("SELECT state,source_url FROM source_record WHERE id=?").get(id))
            .toEqual({ state: "REJECTED", source_url: cveServicesUrl(id) });
    } finally {
        db.close();
    }
});

test("CVE summary reads one committed projection without fetching the raw payload", async () => {
    const { store } = setup();
    const raw = cve().replace('"original"', JSON.stringify("x".repeat(32 * 1024)));

    await store.cve(raw, now);
    await store.sql.batch([
        {
            sql: "UPDATE source_checkpoint SET checked_at=?, complete=1, bootstrap_complete=1 WHERE source IN ('cve','kev')",
            values: [now],
        },
        {
            sql: "INSERT INTO kev_annotation(cve_id, payload_json, catalog_sha256) VALUES(?,?,?)",
            values: [
                "CVE-2026-1234",
                JSON.stringify({ cveID: "CVE-2026-1234", dateAdded: "2026-11-12" }),
                "0".repeat(64),
            ],
        },
    ]);

    const exact = await handle(req("/v1/cves/CVE-2026-1234"), store, undefined, now);
    expect(exact.status).toBe(200);

    const exactBody = await exact.text();
    const { payload_json, ...expected } = object(JSON.parse(exactBody));

    expect(payload_json).toBe(raw);
    expect(expected.cve_complete).toBe(true);
    expect(expected.kev_complete).toBe(true);

    const statements: string[] = [];

    const readModel = new Store({
        ...store.sql,
        first: <T>(query: string, values?: (string | number | null)[]) => {
            statements.push(query);

            return store.sql.first<T>(query, values);
        },
        all: <T>(query: string, values?: (string | number | null)[]) => {
            statements.push(query);

            return store.sql.all<T>(query, values);
        },
    }, {
        put: async () => { throw new Error("unexpected raw write"); },
        get: async () => { throw new Error("unexpected raw read"); },
    });

    const summary = await handle(
        req("/v1/cves/CVE-2026-1234?view=summary"), readModel, undefined, now,
    );

    expect(summary.status).toBe(200);

    const summaryBody = await summary.text();

    expect(JSON.parse(summaryBody)).toEqual(expected);
    expect(summaryBody.length).toBeLessThan(exactBody.length / 10);
    expect(statements).toHaveLength(1);
    expect(statements[0]).not.toMatch(/payload_raw|payload_jsonb|r\.\*/i);
});

test("dashboard reads status and the first recent page in one consistent projection", async () => {
    const { store } = setup();
    await store.cve(cve(), now);

    for (let id = 2000; id < 2101; id++) await store.cve(cve("PUBLISHED", now, "5.2", `CVE-2026-${id}`), now);

    await store.sql.batch([{
        sql: "UPDATE source_checkpoint SET checked_at=?, complete=1, bootstrap_complete=1 WHERE source='cve'",
        values: [now],
    }]);

    const status = await (await handle(req("/v1/status"), store, undefined, now)).json();
    const recent = await (await handle(req("/v1/cves/recent"), store, undefined, now)).json();
    const statements: string[] = [];

    const readOnly = new Store({
        ...store.sql,
        first: <T>(query: string, values?: (string | number | null)[]) => {
            statements.push(query);

            return store.sql.first<T>(query, values);
        },
        all: <T>(query: string, values?: (string | number | null)[]) => {
            statements.push(query);

            return store.sql.all<T>(query, values);
        },
    }, {
        put: async () => { throw new Error("unexpected raw write"); },
        get: async () => { throw new Error("unexpected raw read"); },
    });

    const response = await handle(req("/v1/cves/dashboard"), readOnly, undefined, now);

    expect(response.status).toBe(200);
    const data = object(await response.json());
    const statusModel = object(data.status);
    const recentModel = object(data.recent);
    expect(statusModel.baseline).toEqual(object(status).baseline);
    expect(statusModel.bootstrap_complete).toBe(true);
    const feeds = object(status).feeds;

    if (!Array.isArray(feeds)) throw new Error("expected status feeds");
    expect(statusModel.feeds).toEqual(feeds.map(
        ({ source, checked_at, fetched_at, complete, fresh, error }) => ({
            source, checked_at, fetched_at, complete, fresh, error,
        }),
    ));
    const records = object(recent).records;

    if (!Array.isArray(records)) throw new Error("expected recent revisions");
    expect(recentModel.records).toEqual(records.map(
        ({ id, state, published_at, modified_at, fetched_at }) => ({
            id, state, published_at, modified_at, fetched_at,
        }),
    ));
    expect(recentModel.checked_at).toBe(now);
    expect(recentModel.complete).toBe(true);
    expect(recentModel.next_cursor).toEqual(expect.any(String));
    expect(recentModel.next_cursor).toBe(object(recent).next_cursor);
    expect(statements).toHaveLength(1);
    expect(statements[0]).not.toMatch(/payload_raw|payload_jsonb|payload_sha256|object_key/i);
});
