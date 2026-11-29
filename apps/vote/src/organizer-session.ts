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

export interface ParsedVoterFileEntry {
  publicKey: string;
  secret: string;
}

export function creationWindowError(
  opens: number,
  closes: number,
  nowSeconds = Math.floor(Date.now() / 1000)
): string | null {
  if (closes <= nowSeconds + 5 * 60) return "Election must close at least five minutes from now.";
  if (closes <= opens) return "Election close must be after it opens.";
  return null;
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

function parseCsvRows(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  let afterQuote = false;
  const input = text.replace(/^\uFEFF/u, "");
  for (let index = 0; index < input.length; index += 1) {
    const character = input[index];
    if (character === undefined) continue;
    if (quoted) {
      if (character === '"') {
        if (input[index + 1] === '"') {
          field += '"';
          index += 1;
        } else {
          quoted = false;
          afterQuote = true;
        }
      } else {
        field += character;
      }
    } else if (character === '"' && field === "" && !afterQuote) {
      quoted = true;
    } else if (character === "," || character === "\n" || character === "\r") {
      row.push(field);
      field = "";
      afterQuote = false;
      if (character !== ",") {
        if (row.some((value) => value !== "")) rows.push(row);
        row = [];
        if (character === "\r" && input[index + 1] === "\n") index += 1;
      }
    } else {
      if (afterQuote) throw new TypeError("Voters file is invalid");
      field += character;
    }
  }
  if (quoted) throw new TypeError("Voters file is invalid");
  if (field !== "" || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

export function parseVoterCsv(text: string, election: string): ParsedVoterFileEntry[] {
  const [header, ...rows] = parseCsvRows(text);
  if (header?.join(",") !== "voter,credential,private_link" || rows.length === 0) {
    throw new TypeError("Voters file is invalid");
  }
  return rows.map((row, index) => {
    const [voter, publicKey, privateLink] = row;
    if (
      row.length !== 3 ||
      voter !== String(index + 1) ||
      typeof publicKey !== "string" ||
      !/^[0-9a-f]{64}$/u.test(publicKey) ||
      typeof privateLink !== "string"
    ) {
      throw new TypeError("Voters file is invalid");
    }
    let link: URL;
    try {
      link = new URL(privateLink);
    } catch {
      throw new TypeError("Voters file is invalid");
    }
    const secret = link.hash.startsWith("#c=") ? link.hash.slice(3) : "";
    if (!link.pathname.endsWith(`/e/${election}/vote`) || !/^[A-Za-z0-9_-]{43}$/u.test(secret)) {
      throw new TypeError("Voters file is invalid");
    }
    return { publicKey, secret };
  });
}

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

export function clearOrganizerSession(storage: SessionStore, election: string): void {
  if (!electionId(election)) throw new TypeError("Election id is invalid");
  storage.removeItem(organizerTokenKey(election));
  if (readOrganizerProgress(storage)?.election === election) storage.removeItem(progressKey);
}
