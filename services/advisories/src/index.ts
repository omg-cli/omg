import { handle } from "./service";
import { refreshScheduledAdvisories } from "./ingestion";
import { Store, d1Sql } from "./storage";
import { cachedRead } from "./cache";
import { r2Raw } from "./raw-pack";
import { scheduledPublisherFetcher } from "./publisher";
import { NVD_RECONCILIATION_CRON, reconcileNvd } from "./nvd";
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

        if (event.cron === NVD_RECONCILIATION_CRON) {
            context.waitUntil(reconcileNvd(store, fetch, event.scheduledTime));

            return;
        }

        if (event.cron === RUNTIME_REFRESH_CRON) {
            context.waitUntil(refreshScheduledRuntimes(env, store, event.scheduledTime));

            return;
        }

        context.waitUntil(
            refreshScheduledAdvisories(
                store,
                scheduledPublisherFetcher(fetch),
                event.scheduledTime,
                Number(env.CVE_BATCH_SIZE),
            ),
        );
    },
} satisfies ExportedHandler<Environment>;
