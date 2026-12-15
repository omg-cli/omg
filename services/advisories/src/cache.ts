import { z } from "zod";
import { object, sha256 } from "./domain";

const MAX_CACHE_URL_LENGTH = 8 * 1024;

const CACHE_ORIGIN = /^https?:\/\/(?:[a-z0-9.-]{1,253}|\[[a-f0-9:]{2,39}\])(?::[0-9]{1,5})?$/;

const CACHE_DIGEST = /^[a-f0-9]{64}$/;

const freshnessTimestamp = z.string().transform(value => Date.parse(value));

const epssScoreTimestamp = z.string().transform(value => Date.parse(`${value}T00:00:00Z`));

function publicRead(request: Request): boolean {
    return request.method === "GET" && !request.headers.has("authorization") &&
        !request.headers.has("cookie") &&
        /^\/v1\/(?:arch\/advisories|bundles\/hot|packages\/check|eol(?:\/[a-z0-9-]+)?|cves\/(?:recent|CVE-\d{4}-\d{4,19})|epss\/CVE-\d{4}-\d{4,19}|runtimes\/[a-z]+)$/.test(new URL(request.url).pathname);
}

function discardBody(response: Response) {
    void response.body?.cancel().catch(() => undefined);
}

function conditional(request: Request, response: Response): Response {
    const etag = response.headers.get("etag");

    const matches = request.headers.get("if-none-match")?.split(",")
        .some((tag) => tag.trim() === "*" || tag.trim().replace(/^W\//, "") === etag);

    if (!etag || !matches) return response;
    discardBody(response);

    return new Response(null, { status: 304, headers: response.headers });
}

async function writeCache(cache: Pick<Cache, "put">, key: Request, response: Response): Promise<void> {
    try {
        await cache.put(key, response.clone());
    } catch (error) {
        console.error("advisory_cache_write_failed", error);
    }
}

export async function publicResponse(request: Request, response: Response, now: string): Promise<Response> {
    response.headers.set("Cache-Control", "no-store");

    if (!publicRead(request) || response.status !== 200) return response;
    const text = await response.text();
    const body = object(JSON.parse(text));

    const checked = [body.checked_at, body.cve_checked_at, body.kev_checked_at]
        .filter((value) => value !== undefined);

    const milliseconds = Date.parse(now);
    const epss = new URL(request.url).pathname.startsWith("/v1/epss/");
    const runtime = new URL(request.url).pathname.startsWith("/v1/runtimes/");

    if (runtime) {
        if (body.coverage !== "assessed" || !Array.isArray(body.sources) || body.sources.length === 0 ||
            body.sources.some(source => object(source).complete !== true))
            return new Response(text, { status: response.status, headers: response.headers });
        checked.push(...body.sources.map(source => object(source).checked_at ?? null));
    }

    if (epss && body.status === "unavailable")
        return new Response(text, { status: response.status, headers: response.headers });
    const freshness = epss ? 6 * 60 * 60_000 : 30 * 60_000;
    let ttl = checked.length ? 60 : 0;

    for (const value of checked) {
        const at = freshnessTimestamp.safeParse(value).data ?? NaN;
        ttl = Math.min(ttl, Number.isFinite(at) && at <= milliseconds
            ? Math.max(0, Math.floor((at + freshness - milliseconds) / 1000)) : 0);
    }

    if (epss && body.status === "scored") {
        const day = object(body.score).date;
        const at = epssScoreTimestamp.safeParse(day).data ?? NaN;
        ttl = Math.min(ttl, Number.isFinite(at) ? Math.max(0, Math.floor((at + 2 * 24 * 60 * 60_000 - milliseconds) / 1000)) : 0);
    }

    response.headers.set("ETag", `"${await sha256(text)}"`);

    if (ttl > 0) {
        response.headers.set("Cache-Control", `public, max-age=${ttl}, must-revalidate`);
        response.headers.set("Date", new Date(milliseconds).toUTCString());
        response.headers.set("Expires", new Date(milliseconds + ttl * 1000).toUTCString());
    }

    return conditional(request, new Response(text, { status: response.status, headers: response.headers }));
}

export async function cachedRead(
    request: Request, cache: Pick<Cache, "match" | "put">,
    load: (request: Request) => Promise<Response>, now = Date.now(),
    waitUntil?: (promise: Promise<unknown>) => void,
): Promise<Response> {
    if (request.url.length > MAX_CACHE_URL_LENGTH || !publicRead(request)) return load(request);
    const origin = CACHE_ORIGIN.exec(new URL(request.url).origin)?.[0];

    if (!origin) return load(request);
    const digest = CACHE_DIGEST.exec(await sha256(request.url))?.[0];

    if (!digest) return load(request);
    // Keep the request's zone and distinguish every query without using it as a cache path.
    const key = new Request(`${origin}/.omg/advisory-cache/v1/${digest}`);
    const directives = request.headers.get("cache-control") ?? "";
    const noStore = /(?:^|,)\s*no-store\s*(?:,|$)/i.test(directives);

    const revalidate = noStore || /(?:^|,)\s*(?:no-cache|max-age\s*=\s*0)\s*(?:,|$)/i.test(directives) ||
        request.headers.get("pragma")?.toLowerCase() === "no-cache";

    if (!revalidate) {
        try {
            const hit = await cache.match(key);

            if (hit) {
                if (Date.parse(hit.headers.get("Expires") ?? "") > now)
                    return conditional(request, hit);
                discardBody(hit);
            }
        } catch (error) {
            console.error("advisory_cache_read_failed", error);
        }
    }

    const response = await load(request);

    if (!noStore && response.status === 200 && response.headers.get("Cache-Control")?.startsWith("public,")) {
        const write = writeCache(cache, key, response);

        if (waitUntil) waitUntil(write);
        else await write;
    }

    return conditional(request, response);
}
