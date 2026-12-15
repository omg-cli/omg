import { test, expect } from "bun:test";
import { deltaBatch, readDeltaCursor } from "../src/delta";
import { cveUrl } from "../src/domain";

test("preserves a parse error when canceling the delta stream fails", async () => {
    const body = new ReadableStream<Uint8Array>({
        start(controller) {
            controller.enqueue(new TextEncoder().encode('{"wrong":{}}'));
        },
        cancel() {
            throw new Error("transport cleanup failed");
        },
    });

    await expect(deltaBatch(body, null)).rejects.toThrow("invalid delta root");
    expect(body.locked).toBe(false);
});

const time = "2026-11-13T01:00:00.000Z";

function event(ids: string[]) {
    return {
        fetchTime: time,
        numberOfChanges: ids.length,
        new: ids.map((id) => ({
            cveId: id,
            githubLink: cveUrl(id),
            dateUpdated: time,
        })),
        updated: [],
        error: [],
    };
}

test("streamed delta drains oversized events across bounded checkpoint batches", async () => {
    const raw = JSON.stringify([
        event(Array.from({ length: 10 }, (_, i) => `CVE-2026-${1234 + i}`)),
    ]);

    const one = await deltaBatch(new Response(raw).body, null);
    expect(one.batch.length).toBe(4);
    expect(one.caughtUp).toBe(false);
    const last = one.batch.at(-1);

    if (!last) throw new Error("missing batch");

    const two = await deltaBatch(new Response(raw).body, {
        event: time,
        offset: last.offset,
    });

    expect(two.batch[0]?.item.id).toBe("CVE-2026-1238");
    expect(two.caughtUp).toBe(false);

    const three = await deltaBatch(new Response(raw).body, {
        event: time,
        offset: 8,
    });

    expect(three.batch.length).toBe(2);
    expect(three.caughtUp).toBe(true);
});

test("resumes between feed entries that share a timestamp", async () => {
    const raw = JSON.stringify([
        event(["CVE-2026-1234", "CVE-2026-1236"]),
        event(["CVE-2026-1235", "CVE-2026-1237"]),
    ]);

    const first = await deltaBatch(new Response(raw).body, null, 2);
    expect(first.batch.map(({ item, offset }) => [item.id, offset])).toEqual([
        ["CVE-2026-1234", 1],
        ["CVE-2026-1236", 2],
    ]);
    expect(first.caughtUp).toBe(false);

    expect(first.nextCursor).toEqual({ event: time, offset: 2, feedOrder: true });

    const resumed = await deltaBatch(new Response(raw).body, first.nextCursor, 2);
    expect(resumed.batch.map(({ item, offset }) => [item.id, offset])).toEqual([
        ["CVE-2026-1235", 3],
        ["CVE-2026-1237", 4],
    ]);
    expect(resumed.caughtUp).toBe(true);
});

test("replays a shared timestamp once when resuming a legacy cursor", async () => {
    const raw = JSON.stringify([
        event(["CVE-2026-1236", "CVE-2026-1237"]),
        event(["CVE-2026-1234", "CVE-2026-1235"]),
    ]);

    const replay = await deltaBatch(new Response(raw).body, { event: time, offset: 2 }, 2);

    expect(replay.batch.map(({ item }) => item.id)).toEqual(["CVE-2026-1236", "CVE-2026-1237"]);
    expect(replay.nextCursor).toEqual({ event: time, offset: 2, feedOrder: true });
    expect(replay.caughtUp).toBe(false);

    const next = await deltaBatch(new Response(raw).body, readDeltaCursor(JSON.stringify(replay.nextCursor)), 2);
    expect(next.batch.map(({ item }) => item.id)).toEqual(["CVE-2026-1234", "CVE-2026-1235"]);
    expect(next.caughtUp).toBe(true);
});

test("production batch drains 128 changes before resuming from its last committed offset", async () => {
    const raw = JSON.stringify([
        event(Array.from({ length: 129 }, (_, i) => `CVE-2026-${1234 + i}`)),
    ]);

    const first = await deltaBatch(new Response(raw).body, null, 128);

    expect(first.batch).toHaveLength(128);
    expect(first.batch.at(-1)?.item.id).toBe("CVE-2026-1361");
    expect(first.caughtUp).toBe(false);

    const remaining = await deltaBatch(new Response(raw).body, { event: time, offset: 128 }, 128);

    expect(remaining.batch.map(({ item }) => item.id)).toEqual(["CVE-2026-1362"]);
    expect(remaining.caughtUp).toBe(true);
    await expect(deltaBatch(new Response(raw).body, null, 129)).rejects.toThrow("invalid delta batch limit");
});

test("malformed streams and missing replay history fail closed", async () => {
    await expect(
        deltaBatch(
            new Response(
                JSON.stringify([event(["CVE-2026-1234"])]).slice(0, -1),
            ).body,
            null,
        ),
    ).rejects.toThrow();
    await expect(
        deltaBatch(
            new Response(JSON.stringify([event(["CVE-2026-1234"])])).body,
            { event: "2026-10-01T00:00:00.000Z", offset: 0 },
        ),
    ).rejects.toThrow("continuity");
    await expect(
        deltaBatch(new Response('{"wrong":{}}').body, null),
    ).rejects.toThrow("root");
});

test("zero-change delta events preserve continuity timestamps without false reconciliation", async () => {
    const t0 = "2026-11-13T00:00:00.000Z";
    const t1 = "2026-11-13T01:00:00.000Z";

    const zeroOnly = JSON.stringify([
        { fetchTime: t0, numberOfChanges: 0, new: [], updated: [], error: [] },
        { fetchTime: t1, numberOfChanges: 0, new: [], updated: [], error: [] },
    ]);

    const emptyWindow = await deltaBatch(new Response(zeroOnly).body, { event: t0, offset: 0 });
    expect(emptyWindow.batch).toEqual([]);
    expect(emptyWindow.caughtUp).toBe(true);
    expect(emptyWindow.nextCursor).toBeNull();
    expect(emptyWindow.latestCursor).toEqual({ event: t1, offset: 0 });

    const mixed = JSON.stringify([
        { fetchTime: t0, numberOfChanges: 0, new: [], updated: [], error: [] },
        event(["CVE-2026-1234"]),
    ]);

    const resumed = await deltaBatch(new Response(mixed).body, { event: t0, offset: 0 });
    expect(resumed.batch.map(({ item }) => item.id)).toEqual(["CVE-2026-1234"]);
    expect(resumed.caughtUp).toBe(true);
    expect(resumed.latestCursor).toEqual({ event: time, offset: 1 });
});
