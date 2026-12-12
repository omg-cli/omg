import type { StartRequest } from "../src/contract";
import type { z } from "zod";

export function encodeVerificationEnvironment(request: StartRequest): Record<string, string>;
export function decodeVerificationEnvironment(env: Record<string, string | undefined>): z.infer<ReturnType<typeof z.json>>;
