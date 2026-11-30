import { expect, test } from "bun:test";
import { githubAwareFetch } from "../src/github-cooldown";

const now = "2026-11-30T19:33:00Z";

const firstUrl = "https://api.github.com/repos/adoptium/temurin-vdr-generator/releases/latest";

const otherUrl = "https://api.github.com/repos/oven-sh/bun/security-advisories";

function memory() {
    const objects = new Map<string, string>();

    return {
        put: async (key: string, value: string) => { objects.set(key, value); },
        get: async (key: string) => {
            const value = objects.get(key);

            return value === undefined ? null : { text: async () => value };
        },
    };
}

test("public cooldown applies across GitHub sources without disabling authenticated refresh or release assets", async () => {
    const raw = memory();
    const reset = Date.parse(now) / 1000 + 600;
    const seen: string[] = [];

    const fetcher = async (url: string) => {
        seen.push(url);

        if (seen.length === 1) return new Response(null, {
            status: 403,
            headers: { "x-ratelimit-remaining": "0", "x-ratelimit-reset": String(reset) },
        });

        return Response.json([]);
    };

    expect((await githubAwareFetch(fetcher, raw, firstUrl, {}, now, false)).status).toBe(403);
    await expect(githubAwareFetch(fetcher, raw, otherUrl, {}, now, false)).rejects.toThrow("cooldown");
    expect((await githubAwareFetch(fetcher, raw, otherUrl, {}, now, true)).status).toBe(200);

    const asset = "https://release-assets.githubusercontent.com/fixture";
    expect((await githubAwareFetch(fetcher, raw, asset, {}, now, false)).status).toBe(200);
    expect((await githubAwareFetch(fetcher, raw, firstUrl, {}, new Date(reset * 1000).toISOString(), false)).status).toBe(200);
    expect(seen).toEqual([firstUrl, otherUrl, asset, firstUrl]);
});

test("secondary throttling follows Retry-After without blocking ordinary permission errors", async () => {
    const raw = memory();
    const forbidden = async () => Response.json({ message: "Resource not accessible" }, { status: 403 });
    const throttled = async () => new Response(null, { status: 429, headers: { "Retry-After": "300" } });

    expect((await githubAwareFetch(forbidden, raw, firstUrl, {}, now, true)).status).toBe(403);
    expect((await githubAwareFetch(throttled, raw, firstUrl, {}, now, true)).status).toBe(429);
    await expect(githubAwareFetch(forbidden, raw, otherUrl, {}, "2026-11-30T19:37:59Z", true)).rejects.toThrow("cooldown");
    expect((await githubAwareFetch(forbidden, raw, otherUrl, {}, "2026-11-30T19:38:00Z", true)).status).toBe(403);
});
