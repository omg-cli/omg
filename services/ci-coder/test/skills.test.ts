import assert from "node:assert/strict";
import { test } from "bun:test";
import { Session } from "@opencode/schema/session";
import { createRequiredSkillsPlugin } from "../src/skills";
import { instructionManifest, repairInstructions } from "../src/instruction-profiles";

test("all CI-Coder profiles inject only the 168-byte minimal root and issue a content-bound receipt", async () => {
  const skills = await createRequiredSkillsPlugin("repair");
  const hooks = new Map<string, (context: { sessionID: string; system: { type: string; text: string }[] }) => void>();
  let skillTransformCalled = false;

  const dispose = await skills.plugin.setup({
    skill: {
      async transform() {
        skillTransformCalled = true;

        return { dispose: async () => {} };
      },
    },
    session: {
      async hook(kind, callback) {
        // SAFETY: Test harness registers session hooks whose runtime context matches the typed fixture shape.
        hooks.set(kind, callback as (context: { sessionID: string; system: { type: string; text: string }[] }) => void);

        return { dispose: async () => {} };
      },
    },
  });

  assert.equal(skillTransformCalled, false);
  assert.deepEqual([...hooks.keys()].sort(), ["compaction", "context", "generate"]);

  const sessionID = Session.ID.create();
  assert.throws(() => skills.assertDelivered(sessionID), /has not been delivered/);

  for (const kind of ["context", "compaction", "generate"]) {
    const context = { sessionID, system: [{ type: "text", text: "existing" }] };
    hooks.get(kind)!(context);
    assert.equal(context.system[0]?.text, repairInstructions);
    assert.equal(context.system[1]?.text, "existing");
  }

  assert.deepEqual(skills.assertDelivered(sessionID), {
    profile: "repair",
    bundleSha256: instructionManifest.repair,
    sessionId: sessionID,
  });

  await dispose();
  assert.throws(() => skills.assertDelivered(sessionID), /has not been delivered/);
});

test("assertDelivered requires an explicit session when multiple sessions have been delivered", async () => {
  const skills = await createRequiredSkillsPlugin();
  const s1 = Session.ID.create();
  const s2 = Session.ID.create();

  skills.contextHook({ sessionID: s1, system: [] });
  skills.contextHook({ sessionID: s2, system: [] });

  assert.throws(() => skills.assertDelivered(), /has not been delivered/);
  assert.equal(skills.assertDelivered(s1).sessionId, s1);
  assert.equal(skills.assertDelivered(s2).sessionId, s2);
});
