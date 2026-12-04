import { createHash } from "node:crypto";
import type { CodingRequest } from "./request";

export const repairInstructions = "Use the existing checkout. Create worktrees only on explicit request. Preserve dirty or unmerged work and owner data. Verify changes with the narrowest relevant check.\n";

export const instructionManifest = Object.freeze({
  version: 1,
  registrySha256: "4485d809f659e9bed9d3c4974bde9b309d13f6b470cb11d2bd2d4c3795c98b8e",
  repair: createHash("sha256").update(repairInstructions).digest("hex"),
  full: "4c137ca7f487f0b917dab30651f4b5d6a09c4635592e4038f107d9e5b35eee61",
});

export const codingPolicySha256 = createHash("sha256").update(JSON.stringify(instructionManifest)).digest("hex");

export type InstructionProfile = "repair" | "full";

export function instructionProfile(request: Pick<CodingRequest, "testAuditTask" | "dependencyTask" | "diagnosisTask">): InstructionProfile {
  return request.testAuditTask || request.dependencyTask || request.diagnosisTask ? "full" : "repair";
}
