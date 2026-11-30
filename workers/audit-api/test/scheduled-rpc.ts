import { createExecutionContext } from "cloudflare:test";
import { AuditEntrypoint } from "../src/index.js";
import type { Env } from "../src/types.js";

export function runScheduledRpc(env: Env, scheduledTime: number): Promise<void> {
  return new AuditEntrypoint(createExecutionContext(), env).runScheduled(scheduledTime);
}
