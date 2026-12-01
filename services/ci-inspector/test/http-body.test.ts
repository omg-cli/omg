import { expect, test } from "bun:test";
import { readBoundedJson } from "../src/http";

test("returns 413 and releases the reader even when cancellation fails", async () => {
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new Uint8Array(8));
    },
    async cancel() {
      throw new Error("stream already closed");
    },
  });

  expect(await readBoundedJson({ body }, 4)).toEqual({
    kind: "error",
    status: 413,
    error: "Snapshot too large",
  });
  expect(body.locked).toBe(false);
});
