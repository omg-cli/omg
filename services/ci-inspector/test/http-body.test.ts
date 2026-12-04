import { expect, test } from "bun:test";
import { readBoundedJson } from "../src/http";

test("returns 413 even when canceling an oversized body fails", async () => {
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new Uint8Array(8));
    },
    async cancel() {
      throw new Error("stream already closed");
    },
  });

  const headers = new Headers({ "content-type": "application/json" });

  expect(await readBoundedJson({ body, headers }, 4)).toEqual({
    kind: "error",
    status: 413,
    error: "Snapshot too large",
  });
});
