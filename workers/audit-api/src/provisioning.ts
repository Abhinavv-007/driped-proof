import {
  auditLogId,
  auditSlug,
  createApiKey as generateApiKey,
  randomId
} from "./crypto.js";
import type { LogMode, LogRow } from "./types.js";

export const API_KEY_SCOPES = new Set(["append", "read", "export", "admin"]);

export function isValidApiKeyScopes(scopes: readonly unknown[]): scopes is readonly string[] {
  return (
    scopes.length > 0 &&
    scopes.every((scope) => typeof scope === "string" && API_KEY_SCOPES.has(scope)) &&
    new Set(scopes).size === scopes.length
  );
}

export interface ConsoleTenantProvision {
  tenantId: string;
  slug: string;
  name: string;
  ownerUserId: string;
  consoleLogId: string;
  createdAt: number;
}

export function buildConsoleTenant(
  name: string,
  ownerUserId: string,
  now: number
): ConsoleTenantProvision {
  const tenantId = randomId();
  const slug = `${auditSlug(name).slice(0, 40)}-${tenantId.replaceAll("-", "").slice(0, 8)}`;
  return {
    tenantId,
    slug,
    name,
    ownerUserId,
    consoleLogId: `${slug}-console`,
    createdAt: now
  };
}

export function buildConsoleLog(
  tenant: Pick<ConsoleTenantProvision, "tenantId" | "slug">,
  name: string,
  mode: LogMode,
  now: number,
  retentionDays = 400,
  testMode = false
): LogRow {
  return {
    tenantId: tenant.tenantId,
    logId: auditLogId(tenant.slug),
    name,
    mode,
    retentionDays,
    testMode,
    createdAt: now
  };
}

export function buildConsoleApiKey(
  log: LogRow,
  label: string,
  scopes: readonly string[],
  now: number
): {
  keyId: string;
  keyHash: string;
  tenantId: string;
  logId: string;
  label: string;
  scopes: readonly string[];
  now: number;
  key: string;
} {
  const generated = generateApiKey(log.testMode ? "test" : "live");
  return {
    keyId: randomId(),
    keyHash: generated.keyHash,
    tenantId: log.tenantId,
    logId: log.logId,
    label,
    scopes: [...scopes],
    now,
    key: generated.key
  };
}
