import type { Receipt } from "@driped/proof";

export interface ProofCoreClient {
  append(origin: string, entries: Uint8Array[]): Promise<Receipt[]>;
  r2Budget(): Promise<R2BudgetState>;
  receipt(origin: string, index: number): Promise<Receipt>;
  verifierKey(origin: string): Promise<string>;
  consistency(origin: string, oldSize: bigint): Promise<{ checkpoint: string; proof: string[] }>;
  signReadUrl(origin: string, ttlSeconds: number): Promise<string>;
}

export interface R2BudgetState {
  writesFrozen: boolean;
  readsFrozen: boolean;
  reasons: string[];
  storageBytes: number;
  classA: number;
  classB: number;
  checkedAt: number;
}

export interface QueueMessage {
  tenantId: string;
  logId: string;
  eventId: string;
}

export interface ExportMessage {
  exportId: string;
}

export interface RetentionMessage {
  type: "retention";
}

export interface AlertsMessage {
  type: "alerts";
  tenantId: string;
  logId: string;
  eventIds: string[];
  alertIds: string[];
  evaluatedAt: number;
  eventCursor?: number;
  ruleCursor?: number;
}

export type AuditExportMessage = ExportMessage | RetentionMessage | AlertsMessage;

export interface Env {
  DB: D1Database;
  EVENTS: R2Bucket;
  INGEST: Queue<QueueMessage>;
  AUDIT_EXPORT: Queue<AuditExportMessage>;
  PROOF: ProofCoreClient;
  FIREBASE_PROJECT_ID: string;
  AUDIT_MASTER_KEY: string;
  WEBHOOK_SIGNING_SALT: string;
  ALLOWED_ORIGINS?: string;
  ENVIRONMENT?: string;
  TEST_R2_BUDGET?: string;
  TEST_JWKS_URL?: string;
  TEST_NOW?: string;
  TEST_SCHEDULED_D1_QUERY_BUDGET?: string;
}

export type MemberRole = "owner" | "admin" | "auditor";
export type LogMode = "hosted" | "commit";

export interface TenantRow {
  tenantId: string;
  slug: string;
  name: string;
  createdAt: number;
}

export interface LogRow {
  tenantId: string;
  logId: string;
  name: string;
  mode: LogMode;
  retentionDays: number;
  testMode: boolean;
  createdAt: number;
}

export interface ApiKeyRow {
  keyId: string;
  tenantId: string;
  logId: string;
  label: string;
  scopes: string[];
  createdAt: number;
  revokedAt: number | null;
}

export interface AuditEventRow {
  tenantId: string;
  logId: string;
  eventId: string;
  mode: LogMode;
  commitment: string;
  eventTs: number;
  actor: string | null;
  action: string | null;
  resource: string | null;
  source: string | null;
  seq: number | null;
  subjectHash: string | null;
  dekGeneration: number;
  status: "preparing" | "pending" | "integrated";
  logIndex: number | null;
  createdAt: number;
  expiresAt: number;
  deferredPayload?: Uint8Array | null;
}

export interface AlertRow {
  alertId: string;
  tenantId: string;
  logId: string;
  action: string;
  perActor: boolean;
  threshold: number;
  windowSeconds: number;
  webhookUrl: string;
  encryptedSecret: Uint8Array;
  createdAt: number;
}

export interface ExportRow {
  exportId: string;
  tenantId: string;
  logId: string;
  state: "building" | "ready" | "failed" | "expired";
  errorCode: string | null;
  objectKey: string | null;
  from: number | null;
  to: number | null;
  cursor: string | null;
  createdAt: number;
}
