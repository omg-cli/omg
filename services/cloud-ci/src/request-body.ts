import type * as Workers from "@cloudflare/workers-types/index.ts";

export class PayloadTooLarge extends Error {}

export async function readRequestBytes(request: globalThis.Request | Workers.Request, limit: number) {
  const reader = request.body?.getReader();

  if (!reader) return new Uint8Array();
  const chunks: Uint8Array[] = [];
  let size = 0;

  try {
    while (true) {
      const chunk = await reader.read();

      if (chunk.done) break;
      size += chunk.value.byteLength;

      if (size > limit) {
        // Cancellation is best effort. The observed byte count determines the response.
        void reader.cancel().catch(() => undefined);
        throw new PayloadTooLarge();
      }

      chunks.push(chunk.value);
    }
  } finally {
    reader.releaseLock();
  }

  const bytes = new Uint8Array(size);
  let offset = 0;

  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }

  return bytes;
}
