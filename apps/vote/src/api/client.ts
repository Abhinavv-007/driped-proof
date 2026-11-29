import type {
  AggregateItem,
  BallotManifest,
  BoardEntry,
  CastResponse,
  ElectionBundle,
  ElectionSummary,
  EntryResponse,
  Receipt,
  TokenKit
} from "../model";

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string
  ) {
    super(code);
    this.name = "ApiError";
  }
}

type Guard<T> = (value: unknown) => value is T;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function exact(value: unknown, keys: readonly string[]): value is Record<string, unknown> {
  return isRecord(value) && Object.keys(value).sort().join(",") === [...keys].sort().join(",");
}

function isString(value: unknown): value is string {
  return typeof value === "string";
}

function isInteger(value: unknown): value is number {
  return Number.isSafeInteger(value);
}

function isManifest(value: unknown): value is BallotManifest {
  if (
    !exact(value, [
      "v",
      "id",
      "title",
      "org",
      "questions",
      "opens",
      "closes",
      "trustees",
      "trusteeNames",
      "voters",
      "clientBundleHash"
    ]) ||
    value.v !== 1 ||
    !isString(value.id) ||
    !isString(value.title) ||
    !isString(value.org) ||
    !isInteger(value.opens) ||
    !isInteger(value.closes) ||
    !isInteger(value.voters) ||
    !isString(value.clientBundleHash) ||
    !Array.isArray(value.questions) ||
    !Array.isArray(value.trusteeNames) ||
    !value.trusteeNames.every(isString) ||
    !exact(value.trustees, ["n", "k"]) ||
    !isInteger(value.trustees.n) ||
    !isInteger(value.trustees.k)
  ) {
    return false;
  }
  return value.questions.every(
    (question) =>
      exact(question, ["id", "title", "min", "max", "options"]) &&
      isString(question.id) &&
      isString(question.title) &&
      isInteger(question.min) &&
      isInteger(question.max) &&
      Array.isArray(question.options) &&
      question.options.every(
        (option) => exact(option, ["id", "label"]) && isString(option.id) && isString(option.label)
      )
  );
}

function isReceipt(value: unknown): value is Receipt {
  return (
    exact(value, ["v", "origin", "index", "entry", "checkpoint", "proof"]) &&
    value.v === 1 &&
    isString(value.origin) &&
    isInteger(value.index) &&
    isString(value.entry) &&
    isString(value.checkpoint) &&
    Array.isArray(value.proof) &&
    value.proof.every(isString)
  );
}

function isTokenKit(value: unknown): value is TokenKit {
  return (
    (exact(value, ["organizerToken", "trusteeTokens", "credentialToken"]) ||
      exact(value, ["organizerToken", "trusteeTokens", "credentialToken", "logPending"])) &&
    isString(value.organizerToken) &&
    isString(value.credentialToken) &&
    Array.isArray(value.trusteeTokens) &&
    value.trusteeTokens.every(isString) &&
    (value.logPending === undefined || value.logPending === true)
  );
}

function isSummary(value: unknown): value is ElectionSummary {
  if (
    !exact(value, [
      "manifest",
      "status",
      "counts",
      "checkpoint",
      "origin",
      "verifierKey",
      "logPending"
    ]) ||
    !isManifest(value.manifest) ||
    !isString(value.status) ||
    !isString(value.origin) ||
    !isString(value.verifierKey) ||
    typeof value.logPending !== "boolean" ||
    !(value.checkpoint === null || isString(value.checkpoint)) ||
    !exact(value.counts, [
      "trusteeCommits",
      "trusteeShares",
      "credentialChunks",
      "credentials",
      "casts",
      "partialDecryptions"
    ])
  ) {
    return false;
  }
  return Object.values(value.counts).every(isInteger);
}

function isEntryResponse(value: unknown): value is EntryResponse {
  return exact(value, ["index", "receipt"]) && isInteger(value.index) && isReceipt(value.receipt);
}

function isCastResponse(value: unknown): value is CastResponse {
  return (
    exact(value, ["index", "receipt", "tracker", "checkpoint"]) &&
    isInteger(value.index) &&
    isReceipt(value.receipt) &&
    isString(value.tracker) &&
    isString(value.checkpoint)
  );
}

function isBoard(value: unknown): value is BoardEntry[] {
  return (
    Array.isArray(value) &&
    value.every(
      (entry) =>
        exact(entry, ["index", "kind", "t", "body"]) &&
        isInteger(entry.index) &&
        isString(entry.kind) &&
        isInteger(entry.t) &&
        isRecord(entry.body) &&
        [
          "ballot.manifest",
          "ballot.trustee-commit",
          "ballot.trustee-shares",
          "ballot.credentials",
          "ballot.open",
          "ballot.cast",
          "ballot.close",
          "ballot.partial-decrypt",
          "ballot.result"
        ].includes(entry.kind)
    )
  );
}

function isBundle(value: unknown): value is ElectionBundle {
  return (
    exact(value, ["v", "origin", "checkpoint", "entries"]) &&
    value.v === 1 &&
    isString(value.origin) &&
    isString(value.checkpoint) &&
    Array.isArray(value.entries) &&
    value.entries.every(
      (entry) =>
        exact(entry, ["index", "entry", "body"]) && isInteger(entry.index) && isString(entry.entry)
    )
  );
}

function isAggregates(value: unknown): value is AggregateItem[] {
  return (
    Array.isArray(value) &&
    value.every(
      (item) =>
        exact(item, ["q", "o", "A", "B"]) &&
        isString(item.q) &&
        isString(item.o) &&
        isString(item.A) &&
        isString(item.B)
    )
  );
}

function responseGuard<T>(guard: Guard<T>, value: unknown): T {
  if (!guard(value)) throw new ApiError(502, "invalid_response");
  return value;
}

const apiBase =
  (import.meta.env.VITE_BALLOT_API as string | undefined) ?? "https://ballot-api.driped.in";

async function request<T>(
  path: string,
  options: { method?: string; token?: string; body?: unknown } = {},
  guard?: Guard<T>
): Promise<T> {
  const headers = new Headers({ Accept: "application/json" });
  if (options.body !== undefined) headers.set("Content-Type", "application/json");
  if (options.token !== undefined) headers.set("Authorization", `Bearer ${options.token}`);
  let response: Response;
  try {
    response = await fetch(`${apiBase.replace(/\/+$/, "")}${path}`, {
      method: options.method ?? "GET",
      headers,
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
      cache: "no-store",
      referrerPolicy: "no-referrer"
    });
  } catch {
    throw new ApiError(0, "network_unavailable");
  }
  let value: unknown;
  try {
    value = await response.json();
  } catch {
    throw new ApiError(502, "invalid_response");
  }
  if (!response.ok) {
    if (exact(value, ["error"]) && isString(value.error)) {
      throw new ApiError(response.status, value.error);
    }
    throw new ApiError(502, "invalid_response");
  }
  if (guard === undefined) throw new ApiError(500, "missing_response_guard");
  return responseGuard(guard, value);
}

export const api = {
  async createElection(
    manifest: BallotManifest,
    turnstileToken?: string
  ): Promise<{ tokens: TokenKit; pending: boolean }> {
    const response = await request<unknown>(
      "/v1/elections",
      {
        method: "POST",
        body: {
          manifest,
          ...(turnstileToken === undefined ? {} : { "cf-turnstile-response": turnstileToken })
        }
      },
      isTokenKit
    );
    const tokens = responseGuard(isTokenKit, response);
    return { tokens, pending: tokens.logPending === true };
  },
  summary(id: string) {
    return request(`/v1/elections/${encodeURIComponent(id)}`, {}, isSummary);
  },
  board(id: string, from = 0, limit = 200) {
    return request(
      `/v1/elections/${encodeURIComponent(id)}/board?from=${from}&limit=${limit}`,
      {},
      isBoard
    );
  },
  exportBundle(id: string) {
    return request(`/v1/elections/${encodeURIComponent(id)}/export`, {}, isBundle);
  },
  aggregates(id: string) {
    return request(`/v1/elections/${encodeURIComponent(id)}/aggregates`, {}, isAggregates);
  },
  ballotReceipt(id: string, tracker: string) {
    return request(
      `/v1/elections/${encodeURIComponent(id)}/ballots/${encodeURIComponent(tracker)}`,
      {},
      (value): value is { index: number; receipt: Receipt } =>
        exact(value, ["index", "receipt"]) && isInteger(value.index) && isReceipt(value.receipt)
    );
  },
  lastTracker(id: string, credential: string) {
    return request(
      `/v1/elections/${encodeURIComponent(id)}/credentials/${encodeURIComponent(credential)}/last`,
      {},
      (value): value is { lastTracker: string } =>
        exact(value, ["lastTracker"]) && isString(value.lastTracker)
    );
  },
  trusteeCommit(id: string, token: string, body: unknown) {
    return request(
      `/v1/elections/${encodeURIComponent(id)}/trustee-commit`,
      {
        method: "POST",
        token,
        body
      },
      isEntryResponse
    );
  },
  trusteeShares(id: string, token: string, body: unknown) {
    return request(
      `/v1/elections/${encodeURIComponent(id)}/trustee-shares`,
      {
        method: "POST",
        token,
        body
      },
      isEntryResponse
    );
  },
  credentials(id: string, token: string, body: unknown) {
    return request(
      `/v1/elections/${encodeURIComponent(id)}/credentials`,
      {
        method: "POST",
        token,
        body
      },
      isEntryResponse
    );
  },
  open(id: string, token: string, body: unknown) {
    return request(
      `/v1/elections/${encodeURIComponent(id)}/open`,
      {
        method: "POST",
        token,
        body
      },
      isEntryResponse
    );
  },
  cast(id: string, body: unknown) {
    return request(
      `/v1/elections/${encodeURIComponent(id)}/cast`,
      {
        method: "POST",
        body
      },
      isCastResponse
    );
  },
  close(id: string, token: string, body: unknown) {
    return request(
      `/v1/elections/${encodeURIComponent(id)}/close`,
      {
        method: "POST",
        token,
        body
      },
      isEntryResponse
    );
  },
  partialDecrypt(id: string, token: string, body: unknown) {
    return request(
      `/v1/elections/${encodeURIComponent(id)}/partial-decrypt`,
      {
        method: "POST",
        token,
        body
      },
      isEntryResponse
    );
  }
};

export function pinnedLogKey(origin: string): string | undefined {
  const raw = (import.meta.env.VITE_PINNED_LOG_KEYS as string | undefined) ?? "{}";
  try {
    const parsed: unknown = JSON.parse(raw);
    return isRecord(parsed) && isString(parsed[origin]) ? parsed[origin] : undefined;
  } catch {
    throw new ApiError(500, "invalid_pinned_log_keys");
  }
}

export function expectedBallotOrigin(id: string): string {
  return `proof.driped.in/ballot/${id}`;
}

export function assertBallotIdentity(
  id: string,
  origin: string,
  verifierKey: string,
  pinnedKey?: string
): void {
  if (origin !== expectedBallotOrigin(id)) throw new ApiError(401, "origin_mismatch");
  if (pinnedKey !== undefined && pinnedKey !== verifierKey) {
    throw new ApiError(401, "verifier_key_mismatch");
  }
}

export function publicBaseUrl(): string {
  return (import.meta.env.VITE_PUBLIC_BASE as string | undefined) ?? "https://vote.driped.in";
}
