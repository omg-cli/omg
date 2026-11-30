import { boundedBody } from "./domain";
import { type Fetcher } from "./ingestion";
import { type RawStore } from "./storage";

const GITHUB = "https://api.github.com";

export class GitHubCooldownActive extends Error {
    constructor() {
        super("GitHub rate limit cooldown is active");
    }
}

function headerNumber(headers: Headers, name: string) {
    const value = headers.get(name);

    return value !== null && /^\d{1,12}$/.test(value) ? Number(value) : null;
}

async function githubDelay(response: Response, now: number) {
    const retry = headerNumber(response.headers, "retry-after");
    const remaining = headerNumber(response.headers, "x-ratelimit-remaining");
    const reset = headerNumber(response.headers, "x-ratelimit-reset");

    if (retry === null && remaining !== 0 && response.status !== 429) {
        const message = await boundedBody(response.body, 32 * 1024).catch(() => "");

        if (!/rate[ -]limit/i.test(message)) return null;
    }

    return Math.max(now + 60_000, now + (retry ?? 0) * 1000, remaining === 0 ? (reset ?? 0) * 1000 : 0);
}

async function readUntil(raw: RawStore, key: string) {
    const previous = await raw.get(key);

    return Number(await previous?.text() || 0);
}

export async function githubAwareFetch(
    fetcher: Fetcher, raw: RawStore, url: string, init: RequestInit, now: string, authenticated: boolean,
) {
    if (new URL(url).origin !== GITHUB) return fetcher(url, init);

    const key = `runtime/github-cooldown-${authenticated ? "authenticated" : "public"}.txt`;
    const timestamp = Date.parse(now);

    if (await readUntil(raw, key) > timestamp) throw new GitHubCooldownActive();

    const response = await fetcher(url, init);

    if (response.status !== 403 && response.status !== 429) return response;

    const until = await githubDelay(response, timestamp);

    if (until !== null) {
        await raw.put(key, String(Math.max(until, await readUntil(raw, key))));
    }

    return response;
}
