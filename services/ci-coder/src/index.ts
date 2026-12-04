import type { Env } from "./env.js";
import { handleCoderRequest } from "./request.js";
import { createRequiredSkillsPlugin } from "./skills.js";
import { instructionProfile } from "./instruction-profiles.js";

export { Coder } from "./harness.js";

export { ModelPacer } from "./model-pacer";

export default {
  fetch(request: Request, env: Env) {
    return handleCoderRequest(request, env, async (input) => {
      await createRequiredSkillsPlugin(undefined, instructionProfile(input));
    });
  },
};
