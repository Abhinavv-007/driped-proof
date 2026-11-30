import type { Registry } from "./registry.js";
import type { Sequencer } from "./sequencer.js";

export interface Env {
  TILES: R2Bucket;
  SEQUENCER: DurableObjectNamespace<Sequencer>;
  REGISTRY: DurableObjectNamespace<Registry>;
  AUDIT?: {
    runScheduled(scheduledTime: number): Promise<void>;
  };
  LOG_MASTER_SEED: string;
  ROOT_SEED: string;
  READ_TOKEN_KEY: string;
  CF_ACCOUNT_ID?: string;
  CF_ANALYTICS_TOKEN?: string;
  R2_MAX_STORAGE_BYTES?: string;
  R2_MAX_CLASS_A?: string;
  R2_MAX_CLASS_B?: string;
  WITNESSES?: string;
  WITNESS_THRESHOLD?: string;
  PUBLIC_BASE?: string;
  ENVIRONMENT?: string;
  TEST_FAULT?: string;
  TEST_MAX_BATCH_ENTRIES?: string;
  TEST_MAX_BATCH_ORIGIN?: string;
}

export type Visibility = "public" | "private";

export interface RegistryOrigin {
  origin: string;
  visibility: Visibility;
  size: bigint;
  root: Uint8Array;
  updated_at: number;
  last_root_logged_size: bigint;
  last_cosigned_root_size: bigint;
  last_seen_size: bigint;
  last_seen_root: Uint8Array;
}

export interface RegistryAlert {
  id: number;
  origin: string;
  message: string;
  created_at: number;
}

export interface WitnessConfig {
  name: string;
  url: string;
  vkey: string;
}
