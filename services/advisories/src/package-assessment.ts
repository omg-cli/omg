import { compare as comparePep440, valid as validPep440 } from "@renovatebot/pep440";
import { compare as compareSemver, valid as validSemver } from "semver";
import { boundedBody, date, object, sha256, string } from "./domain";
import { type Fetcher } from "./ingestion";

export const PACKAGE_ASSESSMENT_PATH = "/v2/packages/assess";

const OSV = "https://api.osv.dev/v1/query";

const MAX_PACKAGES = 8;

const MAX_PAGES = 4;

const MAX_RECORDS = 128;

const MAX_PAGE_BYTES = 512 * 1024;

const MAX_VERSION = 128;

const MAX_NAME = 214;

const JSON_HEADERS = { "Content-Type": "application/json", Accept: "application/json" };

type Coordinate = { ecosystem: "npm" | "PyPI"; name: string; version: string };

type JsonObject = ReturnType<typeof object>;

type Gap = "source_unavailable" | "source_rate_limited" | "source_deadline" | "source_invalid_response" |
    "source_budget_exceeded" | "unresolved_advisory_evidence";

type RangeEvent = { kind: "introduced" | "fixed" | "last_affected" | "limit"; version: string };

type Interval = { introduced: string; end: RangeEvent | null };

type Evidence = { kind: "listed_version"; version: string } | ({ kind: "range"; type: string } & Interval);

type Finding = {
    id: string;
    modified: string;
    kind: "vulnerability" | "malware";
    aliases: string[];
    url: string;
    fixed_versions: string[];
    evidence: Evidence[];
};

type State = { findings: Finding[]; unresolved: Set<string>; gaps: Set<Gap>; hashes: string[] };

function list(row: JsonObject, field: string, limit: number): JsonObject[string][] {
    const values = row[field];

    if (values === undefined) return [];

    if (!Array.isArray(values)) throw new Error("invalid advisory array");

    if (values.length > limit) throw new Error("advisory array exceeds limit");

    return values;
}

function nameKey(ecosystem: Coordinate["ecosystem"], name: string) {
    return ecosystem === "PyPI" ? name.toLowerCase().replace(/[-_.]+/g, "-") : name;
}

function validVersion(ecosystem: Coordinate["ecosystem"], version: string) {
    if (!version || version.length > MAX_VERSION || version.trim() !== version) return false;

    if (ecosystem === "PyPI") {
        // The comparator stores numeric components as JavaScript numbers.
        const imprecise = version.match(/\d+/g)?.some(part => !Number.isSafeInteger(Number(part)));

        return !imprecise && validPep440(version) !== null;
    }

    return /^\d/.test(version) && validSemver(version) !== null;
}

function readCoordinate(row: JsonObject): Coordinate {
    const ecosystem = row.ecosystem;
    const name = string(row.name);
    const version = string(row.version);

    if ((ecosystem !== "npm" && ecosystem !== "PyPI") || Object.keys(row).length !== 3)
        throw new Error("invalid package ecosystem or fields");

    const namePattern = ecosystem === "npm"
        ? /^(?:@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*$/
        : /^[A-Za-z0-9](?:[-_.A-Za-z0-9]*[A-Za-z0-9])?$/;

    if (name.length > MAX_NAME || name.trim() !== name || !namePattern.test(name) || !validVersion(ecosystem, version))
        throw new Error("invalid package coordinate");

    return { ecosystem, name: nameKey(ecosystem, name), version };
}

function readEvent(row: JsonObject, ecosystem: Coordinate["ecosystem"]): RangeEvent {
    const [kind] = Object.keys(row);

    if (Object.keys(row).length !== 1 ||
        (kind !== "introduced" && kind !== "fixed" && kind !== "last_affected" && kind !== "limit"))
        throw new Error("invalid OSV range event");
    const version = string(row[kind]);

    if (!(kind === "introduced" && version === "0") && !(kind === "limit" && version === "*") &&
        !validVersion(ecosystem, version)) throw new Error("invalid OSV version");

    return { kind, version };
}

function rangeEvidence(range: JsonObject, coordinate: Coordinate): Evidence[] {
    const type = string(range.type);

    if (type !== "SEMVER" && type !== "ECOSYSTEM") throw new Error("unsupported OSV range");
    const ecosystem = type === "SEMVER" ? "npm" : coordinate.ecosystem;
    const compare = ecosystem === "npm" ? compareSemver : comparePep440;

    if (!validVersion(ecosystem, coordinate.version)) throw new Error("incompatible OSV range type");
    const events = list(range, "events", 128).map(value => readEvent(object(value), ecosystem));
    const timeline = events.filter(event => event.kind !== "limit");
    let limit: RangeEvent | null = null;

    // OSV accepts versions below any limit. For a linear ordering, keep the widest one.
    for (const event of events) {
        if (event.kind !== "limit") continue;

        if (event.version === "*") {
            limit = null;
            break;
        }

        if (limit === null || compare(event.version, limit.version) > 0) limit = event;
    }

    const before = (a: RangeEvent, b: RangeEvent) => {
        const aFirst = a.kind === "introduced" && a.version === "0";
        const bFirst = b.kind === "introduced" && b.version === "0";

        if (aFirst && bFirst) return 0;

        if (aFirst || bFirst) return aFirst ? -1 : 1;

        return compare(a.version, b.version);
    };

    timeline.sort(before);

    if (timeline[0]?.kind !== "introduced" ||
        (timeline.some(event => event.kind === "fixed") && timeline.some(event => event.kind === "last_affected")))
        throw new Error("invalid OSV event sequence");
    const matches: Evidence[] = [];

    for (let index = 0; index < timeline.length; index += 2) {
        const start = timeline[index];
        const end = timeline[index + 1] ?? null;

        if (start?.kind !== "introduced" || end?.kind === "introduced") throw new Error("invalid OSV event sequence");
        let upper = end;

        if (limit !== null) {
            const order = end ? compare(limit.version, end.version) : -1;

            if (order < 0 || (order === 0 && end?.kind === "last_affected")) upper = limit;
        }

        if (start.version !== "0" && compare(coordinate.version, start.version) < 0) continue;

        if (upper !== null) {
            const relation = compare(coordinate.version, upper.version);

            if (relation > 0 || (relation === 0 && upper.kind !== "last_affected")) continue;
        }

        matches.push({ kind: "range", type, introduced: start.version, end: upper });
    }

    return matches;
}

function advisoryId(value: string) {
    if (value.trim() !== value || !/^[A-Za-z0-9][A-Za-z0-9:_.-]{0,127}$/.test(value))
        throw new Error("invalid advisory id");

    return value;
}

function inspectAdvisory(row: JsonObject, id: string, coordinate: Coordinate, now: string, state: State) {
    if (row.withdrawn !== undefined && date(row.withdrawn) <= now) return;
    const modified = date(row.modified);

    if (row.schema_version !== undefined && !/^1\.\d+\.\d+$/.test(string(row.schema_version)))
        throw new Error("unsupported OSV schema");
    const evidence: Evidence[] = [];
    let identified = false;

    for (const value of list(row, "affected", 128)) {
        const affected = object(value);

        // OSV also permits Git-only entries without package coordinates.
        if (affected.package === undefined) continue;
        const identity = object(affected.package);
        const name = string(identity.name);

        if (identity.ecosystem !== coordinate.ecosystem ||
            (name !== "*" && nameKey(coordinate.ecosystem, name) !== coordinate.name)) continue;
        identified = true;

        if (affected.ecosystem_specific !== undefined && Object.keys(object(affected.ecosystem_specific)).length) {
            state.unresolved.add(id);
            continue;
        }

        const versions = list(affected, "versions", 4096);
        const ranges = list(affected, "ranges", 32);

        if (!versions.length && !ranges.length) state.unresolved.add(id);

        for (const value of versions) {
            const version = string(value);

            if (!validVersion(coordinate.ecosystem, version)) {
                state.unresolved.add(id);
                continue;
            }

            const sameVersion = coordinate.ecosystem === "npm" ? coordinate.version === version :
                comparePep440(coordinate.version, version) === 0;

            if (sameVersion) {
                evidence.push({ kind: "listed_version", version });
                break;
            }
        }

        for (const range of ranges) {
            try {
                evidence.push(...rangeEvidence(object(range), coordinate));
            } catch {
                state.unresolved.add(id);
            }
        }
    }

    if (!identified) state.unresolved.add(id);

    if (!evidence.length) return;

    if (evidence.length > 32) state.unresolved.add(id);
    const fixed = new Set<string>();

    for (const item of evidence) {
        if (item.kind === "range" && item.end?.kind === "fixed") fixed.add(item.end.version);
    }

    state.findings.push({
        id, modified, kind: id.startsWith("MAL-") ? "malware" : "vulnerability",
        aliases: list(row, "aliases", 64).map(value => advisoryId(string(value))),
        url: `https://osv.dev/vulnerability/${encodeURIComponent(id)}`,
        fixed_versions: [...fixed].slice(0, 32),
        evidence: evidence.slice(0, 32),
    });
}

async function assessCoordinate(coordinate: Coordinate, fetcher: Fetcher, now: string, signal: AbortSignal) {
    const state: State = { findings: [], unresolved: new Set(), gaps: new Set(), hashes: [] };
    const tokens = new Set<string>();
    const seen = new Set<string>();
    let pageToken = "";

    for (let page = 0; page < MAX_PAGES; page++) {
        try {
            const { ecosystem, name, version } = coordinate;

            const body = pageToken ? { package: { ecosystem, name }, version, page_token: pageToken }
                : { package: { ecosystem, name }, version };

            const response = await fetcher(OSV, { method: "POST", headers: JSON_HEADERS, body: JSON.stringify(body),
                redirect: "manual", signal }).catch(() => null);

            if (!response) {
                state.gaps.add(signal.aborted ? "source_deadline" : "source_unavailable");
                break;
            }

            if (!response.ok) {
                void response.body?.cancel().catch(() => undefined);
                state.gaps.add(response.status === 429 ? "source_rate_limited" : "source_unavailable");
                break;
            }

            const raw = await boundedBody(response.body, MAX_PAGE_BYTES);
            const data = object(JSON.parse(raw));

            if (Object.keys(data).some(key => key !== "vulns" && key !== "next_page_token") ||
                (Object.hasOwn(data, "vulns") && !Array.isArray(data.vulns))) throw new Error("invalid OSV query response");
            const rows = list(data, "vulns", MAX_RECORDS);

            if (seen.size + rows.length > MAX_RECORDS) {
                state.gaps.add("source_budget_exceeded");
                break;
            }

            state.hashes.push(await sha256(raw));

            for (const value of rows) {
                const row = object(value);
                const id = advisoryId(string(row.id));

                if (seen.has(id)) {
                    state.unresolved.add(id);
                    continue;
                }

                seen.add(id);

                try {
                    inspectAdvisory(row, id, coordinate, now, state);
                } catch {
                    state.unresolved.add(id);
                }
            }

            pageToken = data.next_page_token === undefined ? "" : string(data.next_page_token);

            if (!pageToken) break;

            if (pageToken.length > 4096 || tokens.has(pageToken)) throw new Error("invalid OSV pagination");
            tokens.add(pageToken);

            if (page + 1 === MAX_PAGES) state.gaps.add("source_budget_exceeded");
        } catch (error) {
            if (signal.aborted) state.gaps.add("source_deadline");
            else if (error instanceof Error && /exceeds limit/.test(error.message)) state.gaps.add("source_budget_exceeded");
            else state.gaps.add("source_invalid_response");
            break;
        }
    }

    if (state.unresolved.size) state.gaps.add("unresolved_advisory_evidence");

    const status = state.gaps.size ? (state.hashes.length ? "partial" : "unavailable")
        : state.findings.length ? "matched" : "no_match";

    return {
        package: coordinate, status, findings: state.findings, gaps: [...state.gaps],
        unresolved_advisories: [...state.unresolved],
        source: { name: "OSV", url: OSV, queried_at: now, page_sha256: state.hashes },
    };
}

export async function assessPackages(request: Request, now: string, fetcher: Fetcher): Promise<Response> {
    let packages: Coordinate[];

    try {
        const input = object(JSON.parse(await boundedBody(request.body, 8 * 1024)));

        if (Object.keys(input).join() !== "packages") throw new Error("unexpected fields");
        packages = list(input, "packages", MAX_PACKAGES).map(value => readCoordinate(object(value)));

        if (!packages.length) throw new Error("empty batch");
    } catch (error) {
        const tooLarge = error instanceof Error && error.message === "body exceeds limit";

        return Response.json({ error: tooLarge ? "request too large" : "expected 1–8 exact npm or PyPI coordinates" },
            { status: tooLarge ? 413 : 400 });
    }

    const signal = AbortSignal.timeout(12_000);
    const assessments = new Map<string, ReturnType<typeof assessCoordinate>>();

    const results = await Promise.all(packages.map(coordinate => {
        const key = JSON.stringify(coordinate);
        const existing = assessments.get(key);

        if (existing) return existing;
        const pending = assessCoordinate(coordinate, fetcher, now, signal);
        assessments.set(key, pending);

        return pending;
    }));

    return Response.json({ schema_version: 2, matcher_version: 1, mode: "shadow", scope: "public_osv_advisory_matches", results });
}
