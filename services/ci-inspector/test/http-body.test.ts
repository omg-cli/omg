import { expect, test } from "bun:test";
import { readBoundedJson } from "../src/http";

const jsonHeaders = new Headers({ "content-type": "application/json" });

test.each([
  { text: "{}", expected: "value" },
  { text: "{", expected: "error" },
] as const)("releases the body reader after returning $expected", async ({ text, expected }) => {
  const body = new Blob([text]).stream();
  const result = await readBoundedJson({ body, headers: jsonHeaders }, 4);
  expect(result.kind).toBe(expected);
  expect(body.locked).toBe(false);
});

test("returns a bad-request result when another reader already owns the body", async () => {
  const body = new Blob(["{}"]).stream();
  const reader = body.getReader();

  try {
    expect(await readBoundedJson({ body, headers: jsonHeaders }, 4)).toEqual({
      kind: "error", status: 400, error: "Invalid body",
    });
    expect(body.locked).toBe(true);
  } finally {
    reader.releaseLock();
  }
});

test("returns 413 and releases the reader even when cancellation fails", async () => {
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new Uint8Array(8));
    },
    async cancel() {
      throw new Error("stream already closed");
    },
  });

  expect(await readBoundedJson({ body, headers: jsonHeaders }, 4)).toEqual({
    kind: "error",
    status: 413,
    error: "Snapshot too large",
  });
  expect(body.locked).toBe(false);
});
