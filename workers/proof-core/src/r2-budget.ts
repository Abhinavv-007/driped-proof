export const DEFAULT_R2_BUDGET_LIMITS = {
  storageBytes: 9_500_000_000,
  classA: 900_000,
  classB: 9_000_000
} as const;

export const R2_BUDGET_MAX_AGE_MS = 15 * 60_000;

export interface R2BudgetLimits {
  storageBytes: number;
  classA: number;
  classB: number;
}

export interface R2BudgetState extends R2BudgetLimits {
  writesFrozen: boolean;
  readsFrozen: boolean;
  reasons: string[];
  checkedAt: number;
}

export interface R2Usage extends R2BudgetLimits {
  checkedAt: number;
}

export interface R2BudgetConfig {
  CF_ANALYTICS_TOKEN?: string;
  CF_ACCOUNT_ID?: string;
  R2_MAX_STORAGE_BYTES?: string;
  R2_MAX_CLASS_A?: string;
  R2_MAX_CLASS_B?: string;
}

const FREE_ACTIONS = new Set([
  "DeleteObject",
  "DeleteBucket",
  "AbortMultipartUpload",
  "DeleteObjects"
]);

const CLASS_B_ACTIONS = new Set([
  "HeadBucket",
  "HeadObject",
  "GetObject",
  "UsageSummary",
  "GetBucketEncryption",
  "GetBucketLocation",
  "GetBucketCors",
  "GetBucketLifecycleConfiguration"
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function safeCount(value: unknown): number {
  const count = typeof value === "string" ? Number(value) : value;
  if (!Number.isSafeInteger(count) || (count as number) < 0) {
    throw new Error("Cloudflare R2 usage response is malformed");
  }
  return count as number;
}

function configuredLimit(value: string | undefined, maximum: number): number {
  if (value === undefined || value.trim() === "") return maximum;
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 0) return maximum;
  return Math.min(parsed, maximum);
}

export function r2BudgetLimits(config: R2BudgetConfig): R2BudgetLimits {
  return {
    storageBytes: configuredLimit(
      config.R2_MAX_STORAGE_BYTES,
      DEFAULT_R2_BUDGET_LIMITS.storageBytes
    ),
    classA: configuredLimit(config.R2_MAX_CLASS_A, DEFAULT_R2_BUDGET_LIMITS.classA),
    classB: configuredLimit(config.R2_MAX_CLASS_B, DEFAULT_R2_BUDGET_LIMITS.classB)
  };
}

export function classifyR2Action(actionType: string): "free" | "classA" | "classB" {
  if (FREE_ACTIONS.has(actionType)) return "free";
  if (CLASS_B_ACTIONS.has(actionType)) return "classB";
  return "classA";
}

export function usageUnknownBudget(previous?: Partial<R2BudgetState>): R2BudgetState {
  return {
    writesFrozen: true,
    readsFrozen: true,
    reasons: ["usage_unknown"],
    storageBytes: safeStoredCount(previous?.storageBytes),
    classA: safeStoredCount(previous?.classA),
    classB: safeStoredCount(previous?.classB),
    checkedAt: safeStoredCount(previous?.checkedAt)
  };
}

function safeStoredCount(value: unknown): number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : 0;
}

export function evaluateBudget(usage: R2Usage, limits: R2BudgetLimits): R2BudgetState {
  const reasons: string[] = [];
  const writesFrozen = usage.storageBytes >= limits.storageBytes || usage.classA >= limits.classA;
  const readsFrozen = usage.classB >= limits.classB;
  if (usage.storageBytes >= limits.storageBytes) reasons.push("storage_limit");
  if (usage.classA >= limits.classA) reasons.push("class_a_limit");
  if (readsFrozen) reasons.push("class_b_limit");
  return {
    storageBytes: usage.storageBytes,
    classA: usage.classA,
    classB: usage.classB,
    writesFrozen,
    readsFrozen,
    reasons,
    checkedAt: usage.checkedAt
  };
}

export function freshBudgetState(
  state: R2BudgetState,
  config: Pick<R2BudgetConfig, "CF_ANALYTICS_TOKEN" | "CF_ACCOUNT_ID">,
  now = Date.now()
): R2BudgetState {
  const missingCredentials =
    typeof config.CF_ANALYTICS_TOKEN !== "string" ||
    config.CF_ANALYTICS_TOKEN.trim() === "" ||
    typeof config.CF_ACCOUNT_ID !== "string" ||
    config.CF_ACCOUNT_ID.trim() === "";
  const stale =
    !Number.isSafeInteger(state.checkedAt) ||
    state.checkedAt > now ||
    now - state.checkedAt > R2_BUDGET_MAX_AGE_MS;
  if (!missingCredentials && !stale) return state;
  return usageUnknownBudget(state);
}

function parseUsageResponse(body: unknown, checkedAt: number): R2Usage {
  if (!isRecord(body) || (body.errors !== undefined && body.errors !== null)) {
    throw new Error("Cloudflare R2 usage query returned GraphQL errors");
  }
  const data = body.data;
  const viewer = isRecord(data) ? data.viewer : undefined;
  const accounts = isRecord(viewer) ? viewer.accounts : undefined;
  if (!Array.isArray(accounts) || accounts.length !== 1 || !isRecord(accounts[0])) {
    throw new Error("Cloudflare R2 usage response is malformed");
  }
  const account = accounts[0];
  const operations = account.r2OperationsAdaptiveGroups;
  const storage = account.r2StorageAdaptiveGroups;
  if (!Array.isArray(operations) || !Array.isArray(storage)) {
    throw new Error("Cloudflare R2 usage response is malformed");
  }

  let classA = 0;
  let classB = 0;
  for (const operation of operations) {
    if (!isRecord(operation) || !isRecord(operation.sum) || !isRecord(operation.dimensions)) {
      throw new Error("Cloudflare R2 usage response is malformed");
    }
    const action = operation.dimensions.actionType;
    if (typeof action !== "string") throw new Error("Cloudflare R2 usage response is malformed");
    const requests = safeCount(operation.sum.requests);
    const category = classifyR2Action(action);
    if (category === "classA") classA += requests;
    else if (category === "classB") classB += requests;
    if (!Number.isSafeInteger(classA) || !Number.isSafeInteger(classB)) {
      throw new Error("Cloudflare R2 usage response is malformed");
    }
  }

  const newestByBucket = new Map<string, { at: number; bytes: number }>();
  for (const row of storage) {
    if (!isRecord(row) || !isRecord(row.max) || !isRecord(row.dimensions)) {
      throw new Error("Cloudflare R2 usage response is malformed");
    }
    const bucketName = row.dimensions.bucketName;
    const datetime = row.dimensions.datetime;
    if (typeof bucketName !== "string" || bucketName === "" || typeof datetime !== "string") {
      throw new Error("Cloudflare R2 usage response is malformed");
    }
    const at = Date.parse(datetime);
    if (!Number.isFinite(at)) throw new Error("Cloudflare R2 usage response is malformed");
    const bytes = safeCount(row.max.payloadSize) + safeCount(row.max.metadataSize);
    if (!Number.isSafeInteger(bytes)) throw new Error("Cloudflare R2 usage response is malformed");
    const existing = newestByBucket.get(bucketName);
    if (existing === undefined || at > existing.at) newestByBucket.set(bucketName, { at, bytes });
  }
  const storageBytes = [...newestByBucket.values()].reduce((total, row) => total + row.bytes, 0);
  if (!Number.isSafeInteger(storageBytes))
    throw new Error("Cloudflare R2 usage response is malformed");
  return { storageBytes, classA, classB, checkedAt };
}

export async function fetchR2Usage(
  env: Pick<R2BudgetConfig, "CF_ANALYTICS_TOKEN" | "CF_ACCOUNT_ID">,
  now = Date.now()
): Promise<R2Usage> {
  const token = env.CF_ANALYTICS_TOKEN?.trim();
  const accountId = env.CF_ACCOUNT_ID?.trim();
  if (!token || !accountId) throw new Error("R2 usage credentials are not configured");

  const current = new Date(now);
  const monthStart = new Date(Date.UTC(current.getUTCFullYear(), current.getUTCMonth(), 1));
  const start = monthStart.toISOString();
  const end = current.toISOString();
  const storageStart = new Date(now - 2 * 86_400_000).toISOString();
  const query = `query {
    viewer {
      accounts(filter: { accountTag: ${JSON.stringify(accountId)} }) {
        r2OperationsAdaptiveGroups(
          limit: 10000
          filter: { datetime_geq: ${JSON.stringify(start)}, datetime_leq: ${JSON.stringify(end)} }
        ) {
          sum { requests }
          dimensions { actionType }
        }
        r2StorageAdaptiveGroups(
          limit: 10000
          filter: { datetime_geq: ${JSON.stringify(storageStart)}, datetime_leq: ${JSON.stringify(end)} }
          orderBy: [datetime_DESC]
        ) {
          max { payloadSize metadataSize }
          dimensions { bucketName datetime }
        }
      }
    }
  }`;
  const response = await fetch("https://api.cloudflare.com/client/v4/graphql", {
    method: "POST",
    headers: {
      authorization: `Bearer ${token}`,
      "content-type": "application/json"
    },
    body: JSON.stringify({ query }),
    signal: AbortSignal.timeout(10_000)
  });
  if (!response.ok) throw new Error(`Cloudflare R2 usage request failed (${response.status})`);
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw new Error("Cloudflare R2 usage response is malformed");
  }
  return parseUsageResponse(body, now);
}

export function budgetPercentages(
  state: R2BudgetState,
  limits: R2BudgetLimits
): { storagePercent: number; classAPercent: number; classBPercent: number } {
  const percent = (value: number, limit: number) =>
    limit === 0 ? 100 : Math.round((value / limit) * 100);
  return {
    storagePercent: percent(state.storageBytes, limits.storageBytes),
    classAPercent: percent(state.classA, limits.classA),
    classBPercent: percent(state.classB, limits.classB)
  };
}
