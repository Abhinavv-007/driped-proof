import {
  apiKeyInsertStatement,
  logInsertStatement,
  tenantInsertStatements
} from "./data.js";
import { buildConsoleApiKey, buildConsoleLog, buildConsoleTenant } from "./provisioning.js";
import type { SqlInsert } from "./data.js";

export interface BootstrapInput {
  ownerUserId: string;
  tenantName: string;
  logName: string;
  keyLabel: string;
  scopes: readonly string[];
  now?: number;
}

export interface BootstrapPlan {
  tenantId: string;
  logId: string;
  keyId: string;
  key: string;
  sql: string;
}

function sqlLiteral(value: string | number): string {
  if (typeof value === "string") return `'${value.replaceAll("'", "''")}'`;
  if (!Number.isFinite(value)) throw new Error("Bootstrap SQL values must be finite");
  return String(value);
}

function renderInsert(statement: SqlInsert): string {
  let index = 0;
  const sql = statement.sql.replace(/\?/gu, () => {
    const value = statement.values[index];
    if (value === undefined) throw new Error("Bootstrap SQL placeholder mismatch");
    index += 1;
    return sqlLiteral(value);
  });
  if (index !== statement.values.length) throw new Error("Bootstrap SQL placeholder mismatch");
  return `${sql};`;
}

export function createBootstrapPlan(input: BootstrapInput): BootstrapPlan {
  const tenantTime = input.now ?? Date.now();
  const tenant = buildConsoleTenant(input.tenantName, input.ownerUserId, tenantTime);
  const logTime = input.now ?? Date.now();
  const log = buildConsoleLog(tenant, input.logName, "hosted", logTime);
  const keyTime = input.now ?? Date.now();
  const key = buildConsoleApiKey(log, input.keyLabel, input.scopes, keyTime);
  const statements = [
    ...tenantInsertStatements(
      tenant.tenantId,
      tenant.slug,
      tenant.name,
      tenant.ownerUserId,
      tenant.consoleLogId,
      tenant.createdAt
    ),
    logInsertStatement(
      log.tenantId,
      log.logId,
      log.name,
      log.mode,
      log.retentionDays,
      log.createdAt,
      log.testMode
    ),
    apiKeyInsertStatement(key)
  ];
  return {
    tenantId: tenant.tenantId,
    logId: log.logId,
    keyId: key.keyId,
    key: key.key,
    sql: statements.map(renderInsert).join("\n")
  };
}
