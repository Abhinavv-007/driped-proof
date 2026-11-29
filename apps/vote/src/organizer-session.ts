import type { TokenKit } from "./model";

type SessionStore = Pick<Storage, "getItem" | "setItem" | "removeItem">;

export interface OrganizerProgress {
  election: string;
  step: number;
}

export interface ParsedOrganizerKit {
  election: string;
  kit: TokenKit;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function electionId(value: unknown): value is string {
  return typeof value === "string" && /^[a-z0-9][a-z0-9-]{7,62}$/u.test(value);
}

function organizerTokenKey(id: string): string {
  return `organizer:${id}`;
}

const progressKey = "organizer-progress";

export function parseOrganizerKit(value: unknown): ParsedOrganizerKit {
  const requiredKeys = "credentialToken,election,organizerToken,trusteeTokens";
  const pendingKeys = "credentialToken,election,logPending,organizerToken,trusteeTokens";
  if (
    !isRecord(value) ||
    !electionId(value.election) ||
    (Object.keys(value).sort().join(",") !== requiredKeys &&
      !(Object.keys(value).sort().join(",") === pendingKeys && value.logPending === true)) ||
    typeof value.organizerToken !== "string" ||
    !/^[A-Za-z0-9_-]{43}$/u.test(value.organizerToken) ||
    typeof value.credentialToken !== "string" ||
    !/^[A-Za-z0-9_-]{43}$/u.test(value.credentialToken) ||
    !Array.isArray(value.trusteeTokens) ||
    value.trusteeTokens.length === 0 ||
    !value.trusteeTokens.every(
      (token) => typeof token === "string" && /^[A-Za-z0-9_-]{43}$/u.test(token)
    )
  ) {
    throw new TypeError("Access kit is invalid");
  }
  return {
    election: value.election,
    kit: {
      organizerToken: value.organizerToken,
      credentialToken: value.credentialToken,
      trusteeTokens: value.trusteeTokens as string[],
      ...(value.logPending === true ? { logPending: true } : {})
    }
  };
}

export function readOrganizerProgress(storage: SessionStore): OrganizerProgress | null {
  const saved = storage.getItem(progressKey);
  if (saved === null) return null;
  try {
    const value: unknown = JSON.parse(saved);
    if (
      !isRecord(value) ||
      Object.keys(value).sort().join(",") !== "election,step" ||
      !electionId(value.election) ||
      typeof value.step !== "number" ||
      !Number.isSafeInteger(value.step) ||
      Number(value.step) < 2 ||
      Number(value.step) > 4
    ) {
      throw new TypeError("Invalid organizer progress");
    }
    return { election: value.election, step: Number(value.step) };
  } catch {
    storage.removeItem(progressKey);
    return null;
  }
}

export function saveOrganizerProgress(storage: SessionStore, election: string, step: number): void {
  if (!electionId(election) || !Number.isSafeInteger(step) || step < 2 || step > 4) {
    throw new TypeError("Organizer progress is invalid");
  }
  storage.setItem(progressKey, JSON.stringify({ election, step }));
}

export function readOrganizerToken(storage: SessionStore, election: string): string | null {
  const token = storage.getItem(organizerTokenKey(election));
  if (token === null) return null;
  if (/^[A-Za-z0-9_-]{43}$/u.test(token)) return token;
  storage.removeItem(organizerTokenKey(election));
  return null;
}

export function saveOrganizerToken(storage: SessionStore, election: string, token: string): void {
  if (!electionId(election) || !/^[A-Za-z0-9_-]{43}$/u.test(token)) {
    throw new TypeError("Organizer token is invalid");
  }
  storage.setItem(organizerTokenKey(election), token);
}
