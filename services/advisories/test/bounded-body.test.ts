import { expect, test } from "bun:test";
import { boundedBody } from "../src/domain";

test("an oversized body releases its reader and retains the limit diagnostic", async () => {
    const body = new ReadableStream<Uint8Array>({
        start(controller) {
            controller.enqueue(new Uint8Array([1, 2]));
        },
        cancel() {
            throw new Error("upstream cleanup failed");
        },
    });

    await expect(boundedBody(body, 1)).rejects.toThrow("body exceeds limit");
    expect(body.locked).toBeFalse();
});
