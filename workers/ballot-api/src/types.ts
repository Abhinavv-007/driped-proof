import type { Receipt } from "@driped/proof";
import type { ElectionRoom } from "./room.js";

export interface ProofCoreClient {
  append(origin: string, entries: Uint8Array[]): Promise<Receipt[]>;
  receipt(origin: string, index: number): Promise<Receipt>;
  verifierKey(origin: string): Promise<string>;
}

export interface Env {
  ROOMS: DurableObjectNamespace<ElectionRoom>;
  PROOF: ProofCoreClient;
  ALLOWED_ORIGINS?: string;
  PUBLIC_BASE?: string;
  TURNSTILE_SECRET?: string;
  ENVIRONMENT?: string;
  TEST_NOW?: string;
  TEST_CREDENTIAL_CHUNK_LIMIT?: string;
  TEST_PAGE_SIZE?: string;
}
