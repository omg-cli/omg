import { JSONParser } from "@streamparser/json";
import { LIMITS, date, object, parseDeltaEvents, type DeltaItem } from "./domain";

type Cursor = { event: string; offset: number; feedOrder?: boolean };

type Pending = { item: DeltaItem; offset: number };

interface DeltaRange {
    oldest: string | null;
    latest: string | null;
}

export function readDeltaCursor(raw: string): Cursor {
    const parsed = object(JSON.parse(raw));
    const event = date(parsed.event);
    const offset = Number(parsed.offset);

    if (!Number.isSafeInteger(offset) || offset < 0) throw new Error("invalid cursor");

    return { event, offset, feedOrder: parsed.feedOrder === true };
}

export async function deltaBatch(
    body: ReadableStream<Uint8Array> | null,
    cursor: Cursor | null,
    limit = LIMITS.deltaRecords,
) {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 128)
        throw new Error("invalid delta batch limit");

    if (!body) throw new Error("missing delta body");

    const parser = new JSONParser({
        paths: ["$.*"],
        keepStack: false,
        stringBufferSize: 64 * 1024,
    });

    const candidates: Pending[] = [];
    const offsets = new Map<string, number>();
    const splitEvents = new Set<string>();
    const legacyPrefix: Pending[] = [];
    let skippedLegacy = 0;
    let count = 0;
    let events = 0;
    const range: DeltaRange = { oldest: null, latest: null };
    let total = 0;
    let eventBytes = 0;
    parser.onValue = ({ value, parent, key }) => {
        if (!Array.isArray(parent) || !Number.isSafeInteger(key))
            throw new Error("invalid delta root");
        eventBytes = 0;
        events++;

        if (events > 100_000) throw new Error("too many delta events");
        const [parsedEvent] = parseDeltaEvents(JSON.stringify([value]));

        if (!parsedEvent) return;
        const { event, entries } = parsedEvent;

        if (range.oldest === null || event < range.oldest) range.oldest = event;

        if (range.latest === null || event > range.latest) range.latest = event;

        const previousOffset = offsets.get(event) ?? 0;

        if (previousOffset > 0 && entries.length > 0) splitEvents.add(event);
        offsets.set(event, previousOffset + entries.length);
        let offset = previousOffset;

        for (const item of entries) {
            offset++;

            if (cursor && item.event < cursor.event) continue;

            if (cursor && item.event === cursor.event && offset <= cursor.offset) {
                if (!cursor.feedOrder) {
                    skippedLegacy++;

                    if (legacyPrefix.length < limit) legacyPrefix.push({ item, offset });
                }

                continue;
            }

            count++;
            candidates.push({ item, offset });
            candidates.sort(
                (a, b) =>
                    a.item.event.localeCompare(b.item.event) ||
                    a.offset - b.offset,
            );

            if (candidates.length > limit) candidates.pop();
        }
    };

    const reader = body.getReader();

    try {
        while (true) {
            const chunk = await reader.read();

            if (chunk.done) break;
            total += chunk.value.byteLength;
            eventBytes += chunk.value.byteLength;

            if (total > 64 * 1024 * 1024 || eventBytes > 8 * 1024 * 1024)
                throw new Error("delta stream exceeds budget");
            parser.write(chunk.value);
        }

        if (!parser.isEnded) parser.end();
    } catch (error) {
        void reader.cancel().catch(() => undefined);
        throw error;
    } finally {
        reader.releaseLock();
    }

    if (range.oldest === null || range.latest === null)
        throw new Error("empty delta log cannot prove continuity");

    const latestOffset = offsets.get(range.latest);

    if (latestOffset === undefined) throw new Error("missing latest delta event offset");

    if (cursor && cursor.event < range.oldest)
        throw new Error(
            "delta continuity lost; baseline reconciliation required",
        );

    if (cursor && splitEvents.has(cursor.event) && skippedLegacy) {
        candidates.unshift(...legacyPrefix);

        if (candidates.length > limit) candidates.length = limit;
        count += skippedLegacy;
    }

    const last = candidates.at(-1);
    const nextCursor: Cursor | null = last ? { event: last.item.event, offset: last.offset } : null;

    if (nextCursor && splitEvents.has(nextCursor.event)) nextCursor.feedOrder = true;

    return { batch: candidates, caughtUp: count <= limit, nextCursor, latestCursor: { event: range.latest, offset: latestOffset } };
}
