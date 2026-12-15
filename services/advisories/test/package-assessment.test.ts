import { expect, test } from "bun:test";
import { object } from "../src/domain";
import { type Fetcher } from "../src/ingestion";
import { handle } from "../src/service";
import { Store, type Sql } from "../src/storage";

const NOW = "2026-11-30T14:30:00.000Z";

const TOKEN = "public-registry-shadow-token-for-tests";

const PATH = "/v2/packages/assess";

const OSV_URL = "https://api.osv.dev/v1/query";

const SQL: Sql = {
    first: async () => { throw new Error("unexpected database read"); },
    all: async () => { throw new Error("unexpected database read"); },
    batch: async () => { throw new Error("unexpected database write"); },
};

const STORE = new Store(SQL, {
    get: async () => { throw new Error("unexpected object read"); },
    put: async () => { throw new Error("unexpected object write"); },
});

function assess(packages: { ecosystem: string; name: string; version: string }[], fetcher: Fetcher, credential = TOKEN) {
    return handle(
        new Request(`https://advisories.example${PATH}`, {
            method: "POST",
            headers: { Authorization: `Bearer ${credential}`, "Content-Type": "application/json" },
            body: JSON.stringify({ packages }),
        }),
        STORE, undefined, NOW, fetcher, undefined, TOKEN,
    );
}

function advisory(id: string, ecosystem: string, name: string, type: string, events: object[]) {
    return {
        id,
        modified: NOW,
        affected: [{ package: { ecosystem, name }, ranges: [{ type, events }] }],
    };
}

test("rechecks fuzzy OSV matches against the requested npm and PyPI versions", async () => {
    const reply = await assess([
        { ecosystem: "npm", name: "lodash", version: "4.17.10" },
        { ecosystem: "npm", name: "lodash", version: "4.17.21" },
        { ecosystem: "PyPI", name: "Demo_Project", version: "1!1.0rc1" },
        { ecosystem: "PyPI", name: "demo-project", version: "1!1.0" },
    ], async (url, init) => {
        expect(url).toBe(OSV_URL);
        expect(init?.redirect).toBe("manual");
        const headers = new Headers(init?.headers);
        expect(headers.has("authorization")).toBe(false);
        const subject = object(object(JSON.parse(String(init?.body))).package);

        return Response.json({ vulns: subject.ecosystem === "npm"
            ? [advisory("GHSA-29mw-wpgm-hmr9", "npm", "lodash", "SEMVER", [{ introduced: "0" }, { fixed: "4.17.21" }])]
            : [advisory("PYSEC-2026-1", "PyPI", "demo-project", "ECOSYSTEM", [{ introduced: "1!1.0a1" }, { fixed: "1!1.0" }])] });
    });

    expect(reply.status).toBe(200);
    expect(reply.headers.get("Cache-Control")).toBe("no-store");
    expect(await reply.json()).toMatchObject({
        scope: "public_osv_advisory_matches",
        results: [
            { package: { name: "lodash", version: "4.17.10" }, status: "matched",
                findings: [{ id: "GHSA-29mw-wpgm-hmr9", modified: NOW, fixed_versions: ["4.17.21"] }] },
            { package: { version: "4.17.21" }, status: "no_match", findings: [] },
            { package: { name: "demo-project", version: "1!1.0rc1" }, status: "matched",
                findings: [{ id: "PYSEC-2026-1", fixed_versions: ["1!1.0"] }] },
            { package: { version: "1!1.0" }, status: "no_match", findings: [] },
        ],
    });
});

test("retains established matches when a later page is rate limited", async () => {
    let attempts = 0;

    const response = await assess([{ ecosystem: "npm", name: "demo", version: "1.0.0" }], async () => {
        attempts++;

        if (attempts === 2) return new Response("ignored", { status: 429 });

        return Response.json({
            vulns: [advisory("MAL-2026-1", "npm", "demo", "SEMVER", [{ introduced: "0" }, { last_affected: "1.0.0" }])],
            next_page_token: "page-2",
        });
    });

    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({
        results: [{ status: "partial", findings: [{ id: "MAL-2026-1", kind: "malware", fixed_versions: [] }],
            gaps: ["source_rate_limited"] }],
    });
});

test("reports unsupported Git-only evidence and withholds OSV calls for rejected input", async () => {
    let attempts = 0;

    const fetcher: Fetcher = async () => {
        attempts++;

        return Response.json({ vulns: [advisory("TEST-1", "npm", "demo", "GIT", [{ introduced: "0" }])] });
    };

    const coordinate = { ecosystem: "npm", name: "demo", version: "1.0.0" };
    expect((await assess([coordinate], fetcher, "wrong")).status).toBe(401);
    expect((await assess([{ ...coordinate, version: "latest" }], fetcher)).status).toBe(400);
    expect((await assess([{ ...coordinate, ecosystem: "PyPI", version: "9007199254740993.0" }], fetcher)).status).toBe(400);
    expect(attempts).toBe(0);
    const response = await assess([coordinate], fetcher);
    expect(await response.json()).toMatchObject({
        results: [{ status: "partial", findings: [], unresolved_advisories: ["TEST-1"],
            gaps: ["unresolved_advisory_evidence"] }],
    });
});

test("OSV limits form a union and a wildcard leaves the version range open", async () => {
    const entries = [
        { ecosystem: "npm", name: "demo", version: "2.5.0" },
        { ecosystem: "npm", name: "demo", version: "3.0.0" },
    ];

    const response = await assess(entries, async () => Response.json({ vulns: [
        advisory("TEST-1", "npm", "demo", "SEMVER", [
            { introduced: "0" }, { limit: "2.0.0" }, { limit: "3.0.0" },
        ]),
        advisory("TEST-2", "npm", "demo", "SEMVER", [
            { introduced: "0" }, { limit: "2.0.0" }, { limit: "*" },
        ]),
    ] }));

    expect(await response.json()).toMatchObject({
        results: [
            { status: "matched", findings: [{ id: "TEST-1" }, { id: "TEST-2" }] },
            { status: "matched", findings: [{ id: "TEST-2" }] },
        ],
    });
});

test("rejects upstream redirects and never reports a completed lookup", async () => {
    const response = await assess([{ ecosystem: "npm", name: "demo", version: "1.0.0" }], async () =>
        new Response(null, { status: 302, headers: { Location: "https://other.example/" } }));

    expect(await response.json()).toMatchObject({
        results: [{ status: "unavailable", findings: [], gaps: ["source_unavailable"] }],
    });
});

test("reports a source budget gap for an oversized advisory page", async () => {
    const response = await assess([{ ecosystem: "npm", name: "demo", version: "1.0.0" }], async () =>
        Response.json({ vulns: Array.from({ length: 129 }, (_, i) => ({ id: `TEST-${i}` })) }));

    expect(await response.json()).toMatchObject({
        results: [{ status: "unavailable", gaps: ["source_budget_exceeded"] }],
    });
});
