import { boundedBody, date, isGitHubInstallationToken, object } from "./domain";
import { type Fetcher } from "./ingestion";
import { refreshRuntimeProfile } from "./runtime";
import { type Store } from "./storage";

export const RUNTIME_REFRESH_CRON = "2-57/5 * * * *";

const GROUPS = [
    ["java", "zig", "swift"],
    ["python", "erlang", "deno"],
    ["rust", "ruby", "bun", "php"],
] as const;

const fetchUpstream: Fetcher = (url, init) => fetch(url, init);

const RSA = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };

export interface RuntimeRefreshEnvironment {
    ADVISORIES_GITHUB_APP_CLIENT_ID?: string;
    ADVISORIES_GITHUB_APP_INSTALLATION_ID?: string;
    ADVISORIES_GITHUB_APP_PRIVATE_KEY?: string;
}

export function runtimeRefreshBatch(scheduledTime: number) {
    const minute = new Date(scheduledTime).getUTCMinutes();

    return GROUPS[Math.floor(minute / 5) % GROUPS.length] ?? [];
}

function base64Url(bytes: Uint8Array) {
    return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export async function mintRuntimeRefreshToken(
    clientId: string, installationId: string, pem: string, now: Date, fetcher: Fetcher,
) {
    if (!/^[a-zA-Z0-9.-]{1,128}$/.test(clientId) || !/^[1-9]\d{0,19}$/.test(installationId) || pem.length > 8192)
        throw new Error("invalid GitHub App configuration");
    const body = /^-----BEGIN PRIVATE KEY-----\s+([A-Za-z0-9+/=\s]+)\s+-----END PRIVATE KEY-----$/.exec(pem.trim())?.[1];

    if (!body) throw new Error("invalid GitHub App key format");

    const key = await crypto.subtle.importKey("pkcs8",
        Uint8Array.from(atob(body.replace(/\s/g, "")), char => char.charCodeAt(0)), RSA, false, ["sign"]);

    const encoder = new TextEncoder();
    const seconds = Math.floor(now.getTime() / 1000);
    const header = base64Url(encoder.encode(JSON.stringify({ alg: "RS256", typ: "JWT" })));
    const claims = base64Url(encoder.encode(JSON.stringify({ iss: clientId, iat: seconds - 60, exp: seconds + 300 })));
    const unsigned = `${header}.${claims}`;
    const signature = await crypto.subtle.sign(RSA, key, encoder.encode(unsigned));
    const jwt = `${unsigned}.${base64Url(new Uint8Array(signature))}`;

    const response = await fetcher(`https://api.github.com/app/installations/${installationId}/access_tokens`, {
        method: "POST",
        headers: {
            Authorization: `Bearer ${jwt}`,
            Accept: "application/vnd.github+json",
            "Content-Type": "application/json",
            "User-Agent": "OMG-Advisory-Intake",
            "X-GitHub-Api-Version": "2022-11-28",
        },
        body: JSON.stringify({ permissions: { contents: "read" } }),
        redirect: "manual",
        signal: AbortSignal.timeout(10_000),
    });

    if (response.status !== 201) {
        void response.body?.cancel().catch(() => undefined);
        throw new Error("GitHub rejected the installation token request");
    }

    const reply = object(JSON.parse(await boundedBody(response.body, 32 * 1024)));

    if (!isGitHubInstallationToken(reply.token) || Date.parse(date(reply.expires_at)) <= now.getTime() + 60_000)
        throw new Error("invalid GitHub installation token response");

    return reply.token;
}

export async function refreshScheduledRuntimes(
    env: RuntimeRefreshEnvironment, store: Store, scheduledTime: number, fetcher = fetchUpstream,
) {
    const { ADVISORIES_GITHUB_APP_CLIENT_ID: clientId, ADVISORIES_GITHUB_APP_INSTALLATION_ID: installationId,
        ADVISORIES_GITHUB_APP_PRIVATE_KEY: key } = env;

    let token: string | undefined;

    if (clientId && installationId && key) {
        try {
            token = await mintRuntimeRefreshToken(clientId, installationId, key, new Date(), fetcher);
        } catch {
            console.error(JSON.stringify({ event: "advisory_runtime_cron_token_failed" }));
        }
    } else if (clientId || installationId || key) {
        console.error(JSON.stringify({ event: "advisory_runtime_cron_incomplete_configuration" }));
    }

    for (const runtime of runtimeRefreshBatch(scheduledTime)) {
        if (!token && runtime !== "python" && runtime !== "erlang") continue;

        try {
            const checkedAt = new Date().toISOString();
            const result = await refreshRuntimeProfile(runtime, store, checkedAt, fetcher, token);
            const checked = result.refreshed && result.sources.every(source => source.checked_at === checkedAt);
            const event = checked ? "advisory_runtime_cron_complete" : "advisory_runtime_cron_incomplete";
            const evidence = JSON.stringify({ event, runtime, scheduled_at: new Date(scheduledTime).toISOString(), sources: result.sources.map(source => ({ name: source.name, complete: source.complete, checked_at: source.checked_at })) });

            if (checked) console.info(evidence);
            else console.warn(evidence);
        } catch {
            console.error(JSON.stringify({ event: "advisory_runtime_cron_failed", runtime }));
        }
    }
}
