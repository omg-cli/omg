import { SOURCES, boundedBody } from "./domain";
import type { Fetcher } from "./ingestion";

export const cveCommitFeed = "https://github.com/CVEProject/cvelistV5/commits/main/cves/deltaLog.json.atom";

export const kevMirror = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json";

export const cveDiscoveryFeed = "https://vulnerability.circl.lu/recent/cvelistv5.atom?per_page=50";

const cveDirectory = SOURCES.cve.slice(0, -"deltaLog.json".length);

async function latestPublisherCommit(fetcher: Fetcher): Promise<string | null> {
    try {
        const response = await fetcher(cveCommitFeed, {
            redirect: "manual",
            headers: { Accept: "application/atom+xml" },
            signal: AbortSignal.timeout(4_000),
        });

        if (!response.ok) {
            void response.body?.cancel().catch(() => undefined);

            return null;
        }

        const atom = await boundedBody(response.body, 256 * 1024);
        const entry = /<entry(?:\s[^>]*)?>\s*([\s\S]*?)<\/entry>/.exec(atom)?.[1];

        return entry?.match(/<id>tag:github\.com,2008:Grit::Commit\/([0-9a-f]{40})<\/id>/)?.[1] ?? null;
    } catch {
        return null;
    }
}

export function scheduledPublisherFetcher(fetcher: Fetcher): Fetcher {
    let commit: string | null = null;

    return async (url, init) => {
        if (url === SOURCES.cve) commit = await latestPublisherCommit(fetcher);

        if (commit && url.startsWith(cveDirectory)) {
            return fetcher(url.replace("/main/cves/", `/${commit}/cves/`), init);
        }

        return fetcher(url, init);
    };
}

export async function recentCveHints(fetcher: Fetcher, now: string) {
    const response = await fetcher(cveDiscoveryFeed, {
        redirect: "manual",
        headers: {
            Accept: "application/atom+xml",
            "User-Agent": "OMG-Advisories/1.0 (+https://getomg.dev/security/)",
        },
        signal: AbortSignal.timeout(5_000),
    });

    if (!response.ok) {
        void response.body?.cancel().catch(() => undefined);
        throw new Error(`CVE discovery HTTP ${response.status}`);
    }

    const atom = await boundedBody(response.body, 256 * 1024);
    const hints = new Map<string, string>();
    const cutoff = Date.parse(now) - 2 * 60 * 60_000;

    for (const entry of atom.matchAll(/<entry(?:\s[^>]*)?>\s*([\s\S]*?)<\/entry>/g)) {
        const body = entry[1] ?? "";
        const id = /<id>https:\/\/vulnerability\.circl\.lu\/vuln\/(CVE-\d{4}-\d{4,19})<\/id>/i.exec(body)?.[1]?.toUpperCase();
        const updated = /<updated>([^<]+)<\/updated>/.exec(body)?.[1];
        const parsed = Date.parse(updated ?? "");

        if (!id || !Number.isFinite(parsed) || parsed < cutoff || parsed > Date.parse(now)) continue;
        const modified = new Date(parsed).toISOString();
        const previous = hints.get(id);

        if (previous === undefined || modified > previous) hints.set(id, modified);

        if (hints.size >= 50) break;
    }

    return Array.from(hints, ([id, modified]) => ({ id, modified }));
}
