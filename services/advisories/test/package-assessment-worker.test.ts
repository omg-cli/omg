import { expect, test } from "bun:test";
import { fileURLToPath, URL as NodeURL } from "node:url";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { object } from "../src/domain";

test("workerd keeps the shadow assessment opt-in and sends only public coordinates to OSV", async () => {
    const entry = fileURLToPath(new NodeURL("../src/index.ts", import.meta.url));
    const build = await Bun.build({ entrypoints: [entry], target: "browser" });
    const output = build.outputs[0];

    if (!build.success || !output) throw new Error("missing Worker bundle");
    const script = await output.text();
    const token = "package-shadow-fixture-token-minimum-32";
    let requests = 0;
    const forwarded: { url: string; authorization: boolean; cookie: boolean; body: object }[] = [];

    const outbound = async (request: Request) => {
        requests++;
        forwarded.push({
            url: request.url,
            authorization: request.headers.has("authorization"),
            cookie: request.headers.has("cookie"),
            body: object(await request.json()),
        });

        return Response.json({ vulns: [{
            id: "PYSEC-2026-1", modified: "2026-11-20T14:00:00Z",
            affected: [{ package: { ecosystem: "PyPI", name: "demo-project" }, versions: ["1.0.0"] }],
        }] });
    };

    const makeWorker = (bindings: Record<string, string>) => new Miniflare(convertV4MiniflareOptions({
        modules: true, script, compatibilityDate: "2026-11-13", d1Databases: ["DB"],
        r2Buckets: ["RAW"], bindings, outboundService: outbound,
    }));

    const url = "https://advisories.example/v2/packages/assess";
    const headers = { authorization: `Bearer ${token}`, cookie: "tenant=private", "content-type": "application/json" };
    const packageCoordinate = { ecosystem: "PyPI", name: "Demo_Project", version: "1.0" };
    const body = JSON.stringify({ packages: [packageCoordinate, packageCoordinate] });
    const off = makeWorker({});

    try {
        const worker = await off.getWorker();
        expect((await worker.fetch(url, { method: "POST", headers, body })).status).toBe(404);
        expect(requests).toBe(0);
    } finally {
        await off.dispose();
    }

    const on = makeWorker({ PACKAGE_ASSESSMENT_TOKEN: token });

    try {
        const worker = await on.getWorker();
        const response = await worker.fetch(url, { method: "POST", headers, body });
        expect(response.status).toBe(200);
        expect(response.headers.get("cache-control")).toBe("no-store");
        expect(response.headers.has("etag")).toBe(false);
        expect(requests).toBe(1);
        expect(forwarded).toEqual([{
            url: "https://api.osv.dev/v1/query", authorization: false, cookie: false,
            body: { package: { ecosystem: "PyPI", name: "demo-project" }, version: "1.0" },
        }]);

        const assessment = { status: "matched", findings: [{ id: "PYSEC-2026-1" }],
            source: { page_sha256: [expect.stringMatching(/^[0-9a-f]{64}$/)] } };

        expect(await response.json()).toMatchObject({ results: [assessment, assessment] });
    } finally {
        await on.dispose();
    }
}, 30_000);
