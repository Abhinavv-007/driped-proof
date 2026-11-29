import type { Receipt } from "@driped/proof";
import type { RightsState, RightType } from "@driped/rights";
import type { RateLimiter as RateLimiterClass } from "./rate-limit.js";

export interface ProofCoreClient {
  append(origin: string, entries: Uint8Array[]): Promise<Receipt[]>;
  receipt(origin: string, index: number): Promise<Receipt>;
  verifierKey(origin: string): Promise<string>;
}

export interface WorkflowParams {
  requestId: string;
  userId: string;
}

export interface Env {
  DB: D1Database;
  PROOF: ProofCoreClient;
  DEADLINES: Workflow<WorkflowParams>;
  LIMITS: DurableObjectNamespace<RateLimiterClass>;
  FIREBASE_PROJECT_ID: string;
  ALLOWED_ORIGINS?: string;
  ENVIRONMENT?: string;
  TEST_JWKS_URL?: string;
  ADMIN_SECRET?: string;
  VAPID_PUBLIC_KEY?: string;
  VAPID_PRIVATE_KEY?: string;
  VAPID_SUBJECT?: string;
}

export interface RequestRow {
  id: string;
  userId: string;
  companyId: string;
  type: RightType;
  token: string;
  state: RightsState;
  createdAt: number;
  updatedAt: number;
  version: number;
}

export interface DirectoryEntry {
  id: string;
  company: string;
  domains: string[];
  channel: { type: "email" | "web_form" | "in_app"; value: string };
  identifier: { kind: "email" | "mobile" | "account_id"; hint: string };
  sourceUrl: string;
  lastChecked: string;
  status: "unverified" | "verified" | "needs_recheck";
}
