import { expect, mock, test } from "bun:test";
import { cachedRead } from "../src/cache";

const request = new Request("https://advisories.example/v1/cves/recent");

const expires = "Mon, 30 Nov 2026 18:00:00 GMT";

test("delivers a fresh advisory when writing to the cache throws synchronously", async () => {
    const put = mock(() => { throw new Error("cache unavailable"); });

    const result = await cachedRead(
        request,
        { match: async () => undefined, put },
        async () => new Response("from origin", { headers: { "Cache-Control": "public, max-age=60" } }),
    );

    expect(await result.text()).toBe("from origin");
    expect(put).toHaveBeenCalledTimes(1);
});

test("cancels the unused cached body on a matching conditional request", async () => {
    const cancel = mock(() => undefined);
    const body = new ReadableStream<Uint8Array>({ cancel });
    const incoming = new Request(request, { headers: { "If-None-Match": 'W/"known"' } });
    const hit = new Response(body, { headers: { ETag: '"known"', Expires: expires } });

    const result = await cachedRead(
        incoming,
        { match: async () => hit, put: async () => undefined },
        async () => { throw new Error("unexpected origin call"); },
        Date.parse(expires) - 1000,
    );

    expect(result.status).toBe(304);
    expect(result.body).toBeNull();
    expect(cancel).toHaveBeenCalledTimes(1);
});
