import type { BallotManifest, BallotQuestion } from "../model";

export interface CredentialRecord {
  publicKey: string;
  secret: string;
}

export interface TrusteeCreateResult {
  handle: string;
  commit: unknown;
}

export interface RpcPayloads {
  "credential.publicKey": { secret: string };
  "credentials.generate": { count: number };
  "ballot.create": {
    manifest: BallotManifest;
    commits: unknown[];
    setupReceipts: unknown[];
    verifierKey: string;
    origin: string;
    minCosigners: number;
    credentialSecret: string;
    selection: Record<string, string[]>;
    prev: string;
  };
  "ballot.verifyReveal": {
    manifest: BallotManifest;
    commits: unknown[];
    setupReceipts: unknown[];
    verifierKey: string;
    origin: string;
    minCosigners: number;
    ballot: unknown;
    reveal: unknown;
  };
  "trustee.create": { manifest: BallotManifest; index: number };
  "trustee.backup": {
    handle: string;
    passphrase: string;
    manifest: BallotManifest;
    index: number;
  };
  "trustee.restore": {
    encrypted: unknown;
    passphrase: string;
    manifest: BallotManifest;
    index: number;
    commits: unknown[];
    requireFinal: boolean;
  };
  "trustee.shares": { handle: string; commits: unknown[]; manifest: BallotManifest };
  "trustee.finishShares": {
    handle: string;
    manifest: BallotManifest;
    commits: unknown[];
    shares: unknown[];
  };
  "trustee.partial": {
    handle: string;
    manifest: BallotManifest;
    bundle: unknown;
    origin: string;
    verifierKey: string;
    witnessKeys: string[];
    minCosigners: number;
  };
  "receipt.verify": {
    receipt: unknown;
    verifierKey: string;
    origin: string;
    minCosigners: number;
  };
  "tracker.verify": {
    tracker: string;
    ballot: unknown;
    receipt: unknown;
    expectedIndex: number;
    verifierKey: string;
    origin: string;
    minCosigners: number;
  };
  "bundle.verify": {
    bundle: unknown;
    verifierKey: string;
    origin: string;
    witnessKeys: string[];
    minCosigners: number;
  };
  "checkpoint.inspect": { checkpoint: string; verifierKey: string; expectedOrigin: string };
  "manifest.validate": { manifest: BallotManifest };
}

export type RpcMethod = keyof RpcPayloads;

export interface RpcResults {
  "credential.publicKey": string;
  "credentials.generate": CredentialRecord[];
  "ballot.create": {
    ballot: unknown;
    reveal: Array<{ q: string; choices: Array<{ o: string; randomness: string; value: number }> }>;
  };
  "ballot.verifyReveal": boolean;
  "trustee.create": TrusteeCreateResult;
  "trustee.backup": { v: 2; salt: string; nonce: string; ciphertext: string };
  "trustee.restore": { handle: string; index: number; commit: unknown };
  "trustee.shares": unknown;
  "trustee.finishShares": { index: number; ready: true };
  "trustee.partial": unknown;
  "receipt.verify": unknown;
  "tracker.verify": { ok: boolean; reason?: string };
  "bundle.verify": {
    ok: boolean;
    errors: string[];
    totals: Record<string, Record<string, number>> | null;
  };
  "checkpoint.inspect": { origin: string; size: string; root: string; cosigners: number };
  "manifest.validate": true;
}

export interface RpcProgress {
  completed: number;
  total: number;
  question: string;
  option: string;
}

export interface RpcRequest<M extends RpcMethod = RpcMethod> {
  id: number;
  method: M;
  payload: RpcPayloads[M];
}

export type RpcResponse =
  { id: number; ok: true; value: unknown } | { id: number; ok: false; error: string };

export function isQuestionList(value: unknown): value is BallotQuestion[] {
  return Array.isArray(value);
}
