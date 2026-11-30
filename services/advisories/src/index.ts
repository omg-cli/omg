import { handle } from "./service";
import { refresh } from "./ingestion";
import { Store, d1Sql } from "./storage";
import { cachedRead } from "./cache";
import { r2Raw } from "./raw-pack";
import { RUNTIME_REFRESH_CRON, refreshScheduledRuntimes, type RuntimeRefreshEnvironment } from "./runtime-cron";

type Environment = Env & RuntimeRefreshEnvironment & {
    INGEST_TOKEN?: string; RUNTIME_REFRESH_SECRET?: string; PACKAGE_ASSESSMENT_TOKEN?: string;
};

export default {
    fetch(request, env) {
        return cachedRead(
            request, caches.default,
            (input) => handle(input, new Store(d1Sql(env.DB), r2Raw(env.RAW)), env.INGEST_TOKEN,
                new Date().toISOString(), undefined, env.RUNTIME_REFRESH_SECRET, env.PACKAGE_ASSESSMENT_TOKEN),
        );
    },
    scheduled(event, env, context) {
        const store = new Store(d1Sql(env.DB), r2Raw(env.RAW));

        if (event.cron === RUNTIME_REFRESH_CRON) {
            context.waitUntil(refreshScheduledRuntimes(env, store, event.scheduledTime));

            return;
        }

        context.waitUntil(
            refresh(
                store,
                (url, init) => fetch(url, init),
                new Date().toISOString(),
                Number(env.CVE_BATCH_SIZE),
            ),
        );
    },
} satisfies ExportedHandler<Environment>;
