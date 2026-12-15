import { WorkerEntrypoint } from "cloudflare:workers";
import { handle } from "./service";
import { refresh } from "./ingestion";
import { Store, d1Sql, type Sql } from "./storage";
import { pgSql } from "./pg";
import { cachedRead } from "./cache";
import { boundedBody, sha256 } from "./domain";
import { LOCAL_ASSESSMENT_PATH } from "./local-assessment";
import { r2Raw } from "./raw-pack";
import { RUNTIME_REFRESH_CRON, refreshScheduledRuntimes, type RuntimeRefreshEnvironment } from "./runtime-cron";

type Environment = Omit<PgEnv, "DB_BACKEND" | "HYPERDRIVE" | "HYPERDRIVE_REPLICA"> & RuntimeRefreshEnvironment & {
    INGEST_TOKEN?: string;
    RUNTIME_REFRESH_SECRET?: string;
    PACKAGE_ASSESSMENT_TOKEN?: string;
    HYPERDRIVE?: Hyperdrive;
    HYPERDRIVE_REPLICA?: Hyperdrive;
    DB_BACKEND?: string;
};

function normalizeAdvisoryRoute(pathname: string): string {
    if (/^\/v1\/cves\/CVE-\d{4}-\d+$/i.test(pathname)) return "/v1/cves/:id";

    if (/^\/v1\/epss\/CVE-\d{4}-\d+$/i.test(pathname)) return "/v1/epss/:id";

    if (/^\/v1\/runtimes\/[a-z]+$/i.test(pathname)) return "/v1/runtimes/:name";

    if (/^\/v1\/eol\/[a-z0-9-]+$/i.test(pathname)) return "/v1/eol/:product";

    return pathname.slice(0, 64);
}

function isReplicaSafeRead(request: Request): boolean {
    const pathname = new URL(request.url).pathname;

    if (request.method === "POST" && (pathname === "/v1/packages/audit" || pathname === "/v2/packages/assess/local")) return true;

    if (request.method !== "GET") return false;

    return (
        pathname === "/v1/status" ||
        pathname === "/v1/arch/advisories" ||
        pathname === "/v1/bundles/hot" ||
        pathname === "/v1/packages/check" ||
        pathname === "/v1/eol" ||
        /^\/v1\/eol\/[a-z0-9-]+$/.test(pathname) ||
        pathname === "/v1/cves/recent" ||
        pathname === "/v1/cves/dashboard" ||
        /^\/v1\/cves\/CVE-\d{4}-\d{4,19}$/.test(pathname)
    );
}

type OpenSql = { sql: Sql; close?: () => Promise<void> };

function openSql(
    env: Environment,
    route: string,
    preferReplica: boolean,
): OpenSql {
    if (env.DB_BACKEND === "d1") {
        return { sql: d1Sql(env.DB) };
    }

    if (preferReplica && env.HYPERDRIVE_REPLICA) {
        const pg = pgSql(env.HYPERDRIVE_REPLICA.connectionString, {
            application: "omg-advisories",
            route,
            target: "replica",
        });

        return { sql: pg, close: () => pg.close() };
    }

    if (env.HYPERDRIVE) {
        const pg = pgSql(env.HYPERDRIVE.connectionString, {
            application: "omg-advisories",
            route,
            target: "primary",
        });

        return { sql: pg, close: () => pg.close() };
    }

    throw new Error("PostgreSQL backend selected without HYPERDRIVE binding");
}

export class DashboardProjection extends WorkerEntrypoint<Environment> {
    async fetch(request: Request): Promise<Response> {
        const url = new URL(request.url);

        if (request.method !== "GET" || url.pathname !== "/v1/cves/dashboard" || url.search)
            return new Response(null, { status: 404 });

        const env = this.env;

        if (!env.HYPERDRIVE || env.DB_BACKEND === "d1")
            return new Response(null, { status: 503 });

        const { sql, close } = openSql(env, "/v1/cves/dashboard", false);

        try {
            return await handle(request, new Store(sql, r2Raw(env.RAW)));
        } finally {
            if (close) this.ctx.waitUntil(close());
        }
    }
}

export default {
    async fetch(request, env, context) {
        const url = new URL(request.url);

        if (
            request.method === "POST" &&
            url.pathname === LOCAL_ASSESSMENT_PATH &&
            !request.headers.has("authorization") &&
            !request.headers.has("cookie") &&
            !/\bno-cache\b/i.test(request.headers.get("cache-control") ?? "")
        ) {
            let bodyText = "";

            try {
                bodyText = await boundedBody(request.body, 32 * 1024);
            } catch {
                return Response.json({ error: "request too large" }, { status: 413 });
            }

            const cacheKey = new Request(
                `https://advisories-local-cache.internal/v2/packages/assess/local/${await sha256(bodyText)}`,
                { method: "GET" },
            );

            const cached = await caches.default.match(cacheKey).catch(() => undefined);

            if (cached) {
                const hitHeaders = new Headers(cached.headers);
                hitHeaders.set("X-OMG-Cache", "HIT");
                hitHeaders.set("Cache-Control", "no-store");

                return new Response(cached.body, { status: cached.status, headers: hitHeaders });
            }

            const { sql, close } = openSql(env, LOCAL_ASSESSMENT_PATH, true);

            try {
                const replay = new Request(request.url, {
                    method: "POST",
                    headers: request.headers,
                    body: bodyText,
                });

                const fresh = await handle(
                    replay,
                    new Store(sql, r2Raw(env.RAW)),
                    env.INGEST_TOKEN,
                    new Date().toISOString(),
                    undefined,
                    env.RUNTIME_REFRESH_SECRET,
                    env.PACKAGE_ASSESSMENT_TOKEN,
                );

                if (fresh.status === 200) {
                    const text = await fresh.text();
                    context.waitUntil(
                        caches.default
                            .put(
                                cacheKey,
                                new Response(text, {
                                    status: 200,
                                    headers: {
                                        "Content-Type": "application/json; charset=utf-8",
                                        "Cache-Control": "public, max-age=30",
                                    },
                                }),
                            )
                            .catch(() => undefined),
                    );

                    return new Response(text, {
                        status: 200,
                        headers: {
                            "Content-Type": "application/json; charset=utf-8",
                            "Cache-Control": "no-store",
                            "X-OMG-Cache": "MISS",
                        },
                    });
                }

                return fresh;
            } finally {
                if (close) context.waitUntil(close());
            }
        }

        return cachedRead(
            request,
            caches.default,
            async (input) => {
                const route = normalizeAdvisoryRoute(new URL(input.url).pathname);
                const { sql, close } = openSql(env, route, isReplicaSafeRead(input));

                try {
                    return await handle(
                        input,
                        new Store(sql, r2Raw(env.RAW)),
                        env.INGEST_TOKEN,
                        new Date().toISOString(),
                        undefined,
                        env.RUNTIME_REFRESH_SECRET,
                        env.PACKAGE_ASSESSMENT_TOKEN,
                    );
                } finally {
                    if (close) context.waitUntil(close());
                }
            },
            Date.now(),
            (promise) => context.waitUntil(promise),
        );
    },
    scheduled(event, env, context) {
        context.waitUntil(
            (async () => {
                const runtimeRefresh = event.cron === RUNTIME_REFRESH_CRON;

                const { sql, close } = openSql(env, runtimeRefresh ? "cron:runtime-refresh" : "cron:refresh", false);

                try {
                    const store = new Store(sql, r2Raw(env.RAW));

                    if (runtimeRefresh) {
                        await refreshScheduledRuntimes(env, store, event.scheduledTime);

                        return;
                    }

                    await refresh(
                        store,
                        (url, init) => fetch(url, init),
                        new Date().toISOString(),
                        Number(env.CVE_BATCH_SIZE),
                    );
                } finally {
                    if (close) await close();
                }
            })(),
        );
    },
} satisfies ExportedHandler<Environment>;
