import { createHash } from "node:crypto";
import type { CodingRequest } from "./request";

export const repairInstructions = "Use the existing checkout. Create worktrees only on explicit request. Preserve dirty or unmerged work and owner data. Verify changes with the narrowest relevant check.\n";

export const instructionManifest = Object.freeze({
  version: 2,
  repair: createHash("sha256").update(repairInstructions).digest("hex"),
});

export const codingPolicySha256 = createHash("sha256").update(JSON.stringify(instructionManifest)).digest("hex");

export type InstructionProfile = "repair";

export function instructionProfile(_request: Pick<CodingRequest, "testAuditTask" | "dependencyTask" | "diagnosisTask">): InstructionProfile {
  return "repair";
}
