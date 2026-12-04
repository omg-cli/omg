import { expect, mock, test } from "bun:test";
import { createHash } from "node:crypto";

mock.module("cloudflare:workers", () => ({ DurableObject: class {}, WorkerEntrypoint: class {} }));

const { Coder } = await import("../src/harness.ts");

const { codingRuntimeIdentity } = await import("../src/runtime.ts");


const { operationIdentity, parseCodingRequest } = await import("../src/request.ts");

const { createRequiredSkillsPlugin } = await import("../src/skills.ts");

const { createCodingTools } = await import("../src/tools.ts");

test("the SDK tool transform exposes registry reads only for the full profile", async () => {
  for (const profile of ["repair", "full"]) {
    const skills = await createRequiredSkillsPlugin(undefined, profile);
    const tools = [];
    const plugin = createCodingTools({ skills });
    await plugin.setup({ tool: { async transform(register) {
      register({ list: () => [], add: entry => tools.push(entry.name) });
    } } });
    expect(tools.includes("read_skill")).toBe(profile === "full");
    expect(tools).toContain("read_source");
  }
});

function fixture() {
  const content = "export const value = 1;\n";

  const request = parseCodingRequest({
    repository: "omg-cli/omg", sha: "a".repeat(40), branch: "main", runId: "123", attempt: "1",
    diagnosisTask: true,
    source: { repository: "omg-cli/omg", sha: "a".repeat(40), branch: "main", changedPaths: [],
      auditPaths: ["scripts/fixture.mjs"], diff: "", sourceFiles: [{ path: "scripts/fixture.mjs", content,
        blobSha: createHash("sha1").update(`blob ${Buffer.byteLength(content)}\0`).update(content).digest("hex") }] },
  });

  const id = operationIdentity(request);

  const env = { CI_API_TOKEN: "v".repeat(40), CODER_API_TOKEN: "c".repeat(40),
    CI_IMAGE_DIGEST: `sha256:${"b".repeat(64)}`, CI_VERIFIER_REVISION: "d".repeat(40),
    CI_SERVICE: { fetch() { throw new Error("unexpected verifier request"); } } };

  const calls = [];
  const runtime = codingRuntimeIdentity(env, "full");
  const values = new Map([["request", request], ["runtime-identity", JSON.stringify(runtime)]]);

  const host = Object.assign(Object.create(Coder.prototype), {
    ctx: { id: { name: id }, storage: {
      async get(key) { return values.get(key); },
      async put() { throw new Error("unexpected storage mutation"); },
    } }, env,
    harness: {
      async pending() { return []; },
      async wait(value) { calls.push(`wait:${value}`);

 return { status: "done", session: "ses_root", text: "incomplete final fragment" }; },
      session(value) { expect(value).toBe("ses_root");

 return { async history() {
        calls.push("history");

 return [
          { type: "assistant", id: "first", content: [{ type: "text", text: "production edit" }] },
          { type: "assistant", id: "last", content: [{ type: "text", text: `test edit ${env.CODER_API_TOKEN}` }] },
        ];
      } }; },
      async submit() { throw new Error("unexpected model submission"); },
    },
  });

  return { host, calls, id, values };
}

test("actual Coder status reads terminal diagnostic history without model, storage or verifier progression", async () => {
  const { host, calls, id } = fixture();
  const result = await host.status({ diagnosisHistory: true });
  expect(result.status).toBe("done");
  expect(result.diagnosisHistory).toEqual([
    { id: "first", text: ["production edit"] }, { id: "last", text: ["test edit [REDACTED]"] },
  ]);
  expect(calls).toEqual([`wait:${id}`, "history"]);
  expect(result).not.toHaveProperty("diagnosis");
  expect(result).not.toHaveProperty("reason");
});

test("an earlier named operation returns historical provenance without resuming work", async () => {
  const { host, values, calls, id } = fixture();
  host.ctx.id.name = id.replace(/-s-[a-f0-9]+$/, "-s-" + "1".repeat(64));
  const runtime = { bundleSha256: "b".repeat(64), model: "historical" };
  const delivery = { bundleSha256: runtime.bundleSha256, sessionId: "ses_old" };
  values.set("runtime-identity", JSON.stringify(runtime));
  values.set("skills-delivery", delivery);
  const receipt = { checks: ["pass"], privateField: "do not expose" };
  values.set("coding-result", { calls: 2, reads: [], verifiedDigests: [], sessionId: delivery.sessionId,
    skillBundleSha256: runtime.bundleSha256, verification: { id: "old-job", proposalSha256: "c".repeat(64), receipt } });
  const response = await host.status();
  expect(response.status).toBe("incompatible");
  expect(response.runtime).toEqual(runtime);
  expect(response.skillsDelivery).toEqual(delivery);
  expect(response.result).toBeNull();
  expect(response.historical.verification).toEqual({ id: "old-job", proposalSha256: "c".repeat(64),
    receiptSha256: createHash("sha256").update(JSON.stringify(receipt)).digest("hex") });
  expect(JSON.stringify(response)).not.toContain("do not expose");
  expect(calls).toEqual([]);
});

test("start pins the runtime with the request before submission and rejects an incompatible retry", async () => {
  const { host, values, id } = fixture();
  const request = values.get("request");
  values.clear();
  host.ctx.storage.transaction = async run => run({
    get: async key => values.get(key),
    put: async (key, value) => { values.set(key, value); },
  });
  let submits = 0;
  host.harness.submit = async () => {
    expect(values.get("request")).toEqual(request);
    expect(JSON.parse(values.get("runtime-identity")).profile).toBe("full");
    submits++;

    return { accepted: true };
  };

  expect(await host.start(request)).toEqual({ id, accepted: true });
  const saved = JSON.parse(values.get("runtime-identity"));
  values.set("runtime-identity", JSON.stringify({ ...saved, instructionSha256: "f".repeat(64) }));
  await expect(host.start(request)).rejects.toThrow("runtime identity changed");
  expect(submits).toBe(1);
});

test("actual Coder rejects runtime drift before waiting on or continuing an operation", async () => {
  const { host, calls, values } = fixture();
  const runtime = JSON.parse(values.get("runtime-identity"));
  values.set("runtime-identity", JSON.stringify({ ...runtime, verifierRevision: "e".repeat(40) }));
  await expect(host.status({ diagnosisHistory: true })).rejects.toThrow("runtime identity changed");
  expect(calls).toEqual([]);
});
