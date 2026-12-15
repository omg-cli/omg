import type { Plugin } from "@opencode/plugin";
import type { SessionContext } from "@opencode/plugin/promise/session";
import { instructionManifest, repairInstructions, type InstructionProfile } from "./instruction-profiles.js";

const digest = async (value: string) =>
  [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)))]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");

type SkillContext = Pick<SessionContext, "sessionID" | "system">;

type ContextKind = "context" | "compaction" | "generate";

export async function registerRequiredSkillContexts(
  register: (
    kind: ContextKind,
    callback: (context: SkillContext) => void,
  ) => Promise<{ dispose(): Promise<void> }>,
  inject: (context: SkillContext) => void,
) {
  return [
    await register("context", inject),
    await register("compaction", inject),
    await register("generate", inject),
  ];
}

export async function createRequiredSkillsPlugin(profile: InstructionProfile = "repair") {
  const delivered = new Set<string>();
  const injectedText = repairInstructions;
  const instructionSha256 = await digest(injectedText);

  if (instructionSha256 !== instructionManifest[profile])
    throw new Error("Instruction content differs from policy");

  const contextHook = (context: Pick<SessionContext, "sessionID" | "system">) => {
    context.system.unshift({ type: "text", text: injectedText });
    delivered.add(context.sessionID);
  };

  const plugin = {
    id: "omg-required-skills",
    async setup(context: {
      skill: Pick<Plugin.Context["skill"], "transform">;
      session: Pick<Plugin.Context["session"], "hook">;
    }) {
      const registrations = await registerRequiredSkillContexts(context.session.hook, contextHook);

      return async () => {
        for (const registration of registrations) await registration.dispose();
        delivered.clear();
      };
    },
  } satisfies Plugin.Plugin;

  return {
    plugin,
    profile,
    assertDelivered(sessionId?: string) {
      const id = sessionId ?? (delivered.size === 1 ? delivered.values().next().value : undefined);

      if (!id || !delivered.has(id))
        throw new Error("Mandatory skill bundle has not been delivered to this session");

      return { profile, bundleSha256: instructionSha256, sessionId: id };
    },
    contextHook,
  };
}

export type RequiredSkills = Awaited<ReturnType<typeof createRequiredSkillsPlugin>>;
