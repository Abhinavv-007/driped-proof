import { HttpFailure } from "@driped/worker-kit";
import type { Env, R2BudgetState } from "./types.js";

const CACHE_MS = 30_000;
const LIST_CLASS_A_LIMIT = 990_000;
const cache = new WeakMap<Env, { state: R2BudgetState; expiresAt: number }>();

export function unknownBudget(): R2BudgetState {
  return {
    writesFrozen: true,
    readsFrozen: true,
    reasons: ["usage_unknown"],
    storageBytes: 0,
    classA: 0,
    classB: 0,
    checkedAt: 0
  };
}

export async function r2Budget(env: Env): Promise<R2BudgetState> {
  const now = Date.now();
  if (
    env.TEST_R2_BUDGET === "unfrozen" ||
    (env.TEST_R2_BUDGET !== "strict" && env.ENVIRONMENT === "test")
  ) {
    return {
      writesFrozen: false,
      readsFrozen: false,
      reasons: [],
      storageBytes: 0,
      classA: 0,
      classB: 0,
      checkedAt: now
    };
  }
  const cached = cache.get(env);
  if (env.ENVIRONMENT !== "test" && cached !== undefined && now < cached.expiresAt) {
    return cached.state;
  }
  let state: R2BudgetState;
  try {
    state = await env.PROOF.r2Budget();
    if (
      typeof state?.writesFrozen !== "boolean" ||
      typeof state?.readsFrozen !== "boolean" ||
      !Array.isArray(state.reasons) ||
      !Number.isSafeInteger(state.classA) ||
      !Number.isSafeInteger(state.classB) ||
      !Number.isSafeInteger(state.storageBytes) ||
      !Number.isSafeInteger(state.checkedAt)
    ) {
      state = unknownBudget();
    }
  } catch {
    state = unknownBudget();
  }
  if (env.ENVIRONMENT !== "test") cache.set(env, { state, expiresAt: now + CACHE_MS });
  return state;
}

export async function requireR2Writes(env: Env): Promise<R2BudgetState> {
  const state = await r2Budget(env);
  if (state.writesFrozen) throw new HttpFailure(503, "storage_quota_reached", 3600);
  return state;
}

export async function requireR2Reads(env: Env): Promise<R2BudgetState> {
  const state = await r2Budget(env);
  if (state.readsFrozen) throw new HttpFailure(503, "read_quota_reached", 3600);
  return state;
}

export async function canListR2ForDeletion(env: Env): Promise<boolean> {
  const state = await r2Budget(env);
  return !state.reasons.includes("usage_unknown") && state.classA < LIST_CLASS_A_LIMIT;
}
