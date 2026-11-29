import { ed25519 } from "@noble/curves/ed25519.js";
import { decodeBase64, encodeBase64 } from "@driped/proof";
import { sha256 } from "@noble/hashes/sha2.js";

export type DkimStatus = "pass" | "fail" | "none" | "temperror" | "permerror";
export type DkimCanonicalization = "simple" | "relaxed";

export interface DkimTxtResult {
  records: string[];
  ad: boolean;
}

export interface DkimVerificationOptions {
  resolveTxt: (name: string) => Promise<DkimTxtResult>;
  now?: number;
  partialBody?: boolean;
}

export interface DkimVerificationResult {
  result: DkimStatus;
  domain?: string;
  selector?: string;
  algorithm?: string;
  reason?: string;
  dnssec?: boolean;
  warnings?: string[];
}

interface HeaderField {
  name: string;
  raw: Uint8Array;
  unfolded: Uint8Array;
  map: number[];
  start: number;
  end: number;
  contentEnd: number;
}

interface ParsedMessage {
  headers: HeaderField[];
  body: Uint8Array;
}

class DkimFailure extends Error {
  constructor(
    readonly status: DkimStatus,
    readonly reason: string
  ) {
    super(reason);
  }
}

const encoder = new TextEncoder();

function bytesToAscii(bytes: Uint8Array): string {
  let text = "";
  for (const byte of bytes) text += String.fromCharCode(byte);
  return text;
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const result = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

function arrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const buffer = new ArrayBuffer(bytes.length);
  new Uint8Array(buffer).set(bytes);
  return buffer;
}

function findSeparator(raw: Uint8Array): number {
  for (let index = 0; index + 3 < raw.length; index += 1) {
    if (
      raw[index] === 13 &&
      raw[index + 1] === 10 &&
      raw[index + 2] === 13 &&
      raw[index + 3] === 10
    ) {
      return index;
    }
  }
  throw new DkimFailure("permerror", "message_header_separator_missing");
}

function parseMessage(raw: Uint8Array): ParsedMessage {
  const separator = findSeparator(raw);
  const lines: Array<{ start: number; end: number; next: number }> = [];
  for (let start = 0; start < separator;) {
    let end = start;
    while (end + 1 < separator && !(raw[end] === 13 && raw[end + 1] === 10)) end += 1;
    if (end + 1 < separator) {
      lines.push({ start, end, next: end + 2 });
      start = end + 2;
    } else {
      lines.push({ start, end: separator, next: separator + 2 });
      start = separator;
    }
  }
  const headers: HeaderField[] = [];
  for (const line of lines) {
    const startsWithWhitespace = raw[line.start] === 32 || raw[line.start] === 9;
    if (startsWithWhitespace) {
      const previous = headers.at(-1);
      if (previous === undefined) throw new DkimFailure("permerror", "orphan_header_continuation");
      let valueStart = line.start;
      while (valueStart < line.end && (raw[valueStart] === 32 || raw[valueStart] === 9)) {
        valueStart += 1;
      }
      previous.unfolded = concatBytes(
        previous.unfolded,
        Uint8Array.of(32),
        raw.slice(valueStart, line.end)
      );
      previous.map.push(line.start - 2);
      for (let index = valueStart; index < line.end; index += 1) previous.map.push(index);
      previous.raw = raw.slice(previous.start, line.next);
      previous.end = line.next;
      previous.contentEnd = line.end;
      continue;
    }
    let colon = line.start;
    while (colon < line.end && raw[colon] !== 58) colon += 1;
    if (colon === line.start || colon === line.end) {
      throw new DkimFailure("permerror", "invalid_header_field");
    }
    const rawName = bytesToAscii(raw.slice(line.start, colon));
    if (!/^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/u.test(rawName)) {
      throw new DkimFailure("permerror", "invalid_header_name");
    }
    const unfolded = raw.slice(line.start, line.end);
    const map = Array.from({ length: unfolded.length }, (_, index) => line.start + index);
    headers.push({
      name: rawName.toLowerCase(),
      raw: raw.slice(line.start, line.next),
      unfolded,
      map,
      start: line.start,
      end: line.next,
      contentEnd: line.end
    });
  }
  return { headers, body: raw.slice(separator + 4) };
}

function unfoldHeader(raw: Uint8Array): Uint8Array {
  const output: number[] = [];
  for (let index = 0; index < raw.length; index += 1) {
    if (
      raw[index] === 13 &&
      raw[index + 1] === 10 &&
      (raw[index + 2] === 32 || raw[index + 2] === 9)
    ) {
      output.push(32);
      index += 2;
      while (raw[index + 1] === 32 || raw[index + 1] === 9) index += 1;
    } else if (raw[index] === 13 && raw[index + 1] === 10 && index + 2 === raw.length) {
      index += 1;
    } else if (raw[index] === 13 && raw[index + 1] === 10) {
      output.push(13, 10);
      index += 1;
    } else {
      output.push(raw[index] ?? 0);
    }
  }
  return Uint8Array.from(output);
}

function canonicalizeHeader(raw: Uint8Array, mode: DkimCanonicalization): Uint8Array {
  if (mode === "simple") return raw;
  const unfolded = unfoldHeader(raw);
  const colon = unfolded.indexOf(58);
  if (colon < 1) throw new DkimFailure("permerror", "invalid_header_field");
  const name = bytesToAscii(unfolded.slice(0, colon)).toLowerCase();
  const value = unfolded.slice(colon + 1);
  const normalized: number[] = [];
  let pendingWhitespace = false;
  let started = false;
  for (const byte of value) {
    if (byte === 32 || byte === 9) {
      if (started) pendingWhitespace = true;
      continue;
    }
    if (pendingWhitespace) normalized.push(32);
    normalized.push(byte);
    started = true;
    pendingWhitespace = false;
  }
  return concatBytes(
    encoder.encode(`${name}:`),
    Uint8Array.from(normalized),
    encoder.encode("\r\n")
  );
}

export function canonicalizeDkimBody(body: Uint8Array, mode: DkimCanonicalization): Uint8Array {
  const lines: Uint8Array[] = [];
  let start = 0;
  for (let index = 0; index + 1 < body.length; index += 1) {
    if (body[index] === 13 && body[index + 1] === 10) {
      lines.push(body.slice(start, index));
      start = index + 2;
      index += 1;
    } else if (body[index] === 10 || body[index] === 13) {
      throw new DkimFailure("permerror", "invalid_body_line_endings");
    }
  }
  if (start < body.length) lines.push(body.slice(start));
  if (body.length > 0 && (body.at(-1) !== 10 || body.at(-2) !== 13)) {
    throw new DkimFailure("permerror", "invalid_body_line_endings");
  }
  const canonicalLines = lines.map((line) => {
    if (mode === "simple") return line;
    const shortened = line.slice();
    let end = shortened.length;
    while (end > 0 && (shortened[end - 1] === 32 || shortened[end - 1] === 9)) end -= 1;
    const result: number[] = [];
    let whitespace = false;
    for (const byte of shortened.slice(0, end)) {
      if (byte === 32 || byte === 9) {
        whitespace = true;
      } else {
        if (whitespace) result.push(32);
        result.push(byte);
        whitespace = false;
      }
    }
    if (whitespace) result.push(32);
    return Uint8Array.from(result);
  });
  while (canonicalLines.length > 0 && canonicalLines.at(-1)?.length === 0) canonicalLines.pop();
  if (canonicalLines.length === 0) {
    return mode === "relaxed" ? new Uint8Array() : encoder.encode("\r\n");
  }
  return concatBytes(...canonicalLines.flatMap((line) => [line, encoder.encode("\r\n")]));
}

export function canonicalizeDkimHeaders(
  raw: Uint8Array,
  names: readonly string[],
  mode: DkimCanonicalization
): Uint8Array {
  const message = parseMessage(raw);
  const signature = message.headers.find((field) => field.name === "dkim-signature");
  if (signature === undefined) throw new DkimFailure("permerror", "dkim_signature_missing");
  return signedHeaders(raw, message.headers, signature, [...names], mode);
}

function parseTags(value: string): Map<string, string> {
  const tags = new Map<string, string>();
  for (const part of value.split(";")) {
    const equals = part.indexOf("=");
    if (equals < 1) continue;
    const name = part.slice(0, equals).trim().toLowerCase();
    const tagValue = part.slice(equals + 1).trim();
    if (!/^[a-z][a-z0-9_]*$/u.test(name) || tags.has(name)) {
      throw new DkimFailure("permerror", "invalid_or_duplicate_tag");
    }
    tags.set(name, tagValue);
  }
  return tags;
}

function requiredTag(tags: Map<string, string>, name: string): string {
  const value = tags.get(name);
  if (value === undefined || value === "")
    throw new DkimFailure("permerror", `missing_${name}_tag`);
  return value;
}

function parseBase64(value: string): Uint8Array {
  const compact = value.replace(/[ \t\r\n]/gu, "");
  if (!/^[A-Za-z0-9+/]*={0,2}$/u.test(compact)) {
    throw new DkimFailure("permerror", "invalid_base64");
  }
  const padded = compact + "=".repeat((4 - (compact.length % 4)) % 4);
  try {
    return decodeBase64(padded);
  } catch {
    throw new DkimFailure("permerror", "invalid_base64");
  }
}

function parseUnsigned(value: string, name: string): number {
  if (!/^(0|[1-9][0-9]*)$/u.test(value)) throw new DkimFailure("permerror", `invalid_${name}_tag`);
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed)) throw new DkimFailure("permerror", `invalid_${name}_tag`);
  return parsed;
}

function emptyBTag(raw: Uint8Array, field: HeaderField): Uint8Array {
  const unfolded = bytesToAscii(field.unfolded);
  const match = /(?:^|;)[ \t]*b[ \t]*=/iu.exec(unfolded);
  if (match === null) throw new DkimFailure("permerror", "missing_b_tag");
  const equals = match.index + match[0].lastIndexOf("=") + 1;
  const separator = unfolded.indexOf(";", equals);
  const valueEnd = separator < 0 ? unfolded.length : separator;
  const rawStart = field.map[equals] ?? field.contentEnd;
  const rawEnd = field.map[valueEnd] ?? field.contentEnd;
  return concatBytes(raw.slice(field.start, rawStart), raw.slice(rawEnd, field.end));
}

function headerTags(field: HeaderField): Map<string, string> {
  const colon = field.unfolded.indexOf(58);
  return parseTags(bytesToAscii(field.unfolded.slice(colon + 1)));
}

function signedHeaders(
  raw: Uint8Array,
  fields: HeaderField[],
  signatureField: HeaderField,
  names: string[],
  mode: DkimCanonicalization
): Uint8Array {
  const selected: Uint8Array[] = [];
  const used = new Map<string, number>();
  for (const name of names) {
    const matching = fields.filter((field) => field.name === name);
    const count = used.get(name) ?? 0;
    used.set(name, count + 1);
    const field = matching[matching.length - 1 - count];
    if (field !== undefined) selected.push(canonicalizeHeader(field.raw, mode));
  }
  const canonicalSignature = canonicalizeHeader(emptyBTag(raw, signatureField), mode);
  selected.push(canonicalSignature.slice(0, -2));
  return concatBytes(...selected);
}

function parseKeyRecord(record: string): Map<string, string> {
  const tags = parseTags(record);
  if ((tags.get("v") ?? "DKIM1").toUpperCase() !== "DKIM1") {
    throw new DkimFailure("permerror", "unsupported_key_version");
  }
  return tags;
}

function selectKeyRecord(records: readonly string[]): Map<string, string> {
  const matches: Map<string, string>[] = [];
  for (const record of records) {
    let tags: Map<string, string>;
    try {
      tags = parseTags(record);
    } catch {
      continue;
    }
    const version = tags.get("v")?.toUpperCase();
    if (version !== undefined && version !== "DKIM1") continue;
    if (version === undefined && !tags.has("p")) continue;
    matches.push(parseKeyRecord(record));
  }
  if (matches.length !== 1) {
    throw new DkimFailure(
      "permerror",
      matches.length === 0 ? "key_record_missing" : "multiple_key_records"
    );
  }
  return matches[0] as Map<string, string>;
}

function failure(
  result: DkimStatus,
  reason: string,
  fields: Partial<DkimVerificationResult> = {}
): DkimVerificationResult {
  return { result, reason, ...fields };
}

export async function verifyDkim(
  raw: Uint8Array,
  options: DkimVerificationOptions
): Promise<DkimVerificationResult> {
  let message: ParsedMessage;
  try {
    message = parseMessage(raw);
  } catch (error) {
    if (error instanceof DkimFailure) return failure(error.status, error.reason);
    return failure("permerror", "invalid_message");
  }
  const fromCount = message.headers.filter((field) => field.name === "from").length;
  if (fromCount > 1) return failure("permerror", "multiple_from_headers");
  const signatures = message.headers.filter((field) => field.name === "dkim-signature");
  if (signatures.length === 0) return failure("none", "no_dkim_signature");
  if (fromCount === 0) return failure("permerror", "from_header_missing");
  const signatureField = signatures[0];
  if (signatureField === undefined) return failure("none", "no_dkim_signature");
  let domain: string;
  let selector: string;
  let algorithm: string;
  let tags: Map<string, string>;
  try {
    tags = headerTags(signatureField);
    algorithm = requiredTag(tags, "a").toLowerCase();
    domain = requiredTag(tags, "d").toLowerCase();
    selector = requiredTag(tags, "s").toLowerCase();
    if (
      !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/u.test(
        domain
      )
    ) {
      throw new DkimFailure("permerror", "invalid_domain");
    }
    const selectorLabels = selector.split(".");
    if (
      selector.length > 253 ||
      selectorLabels.some(
        (label) => label.length > 63 || !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u.test(label)
      )
    ) {
      throw new DkimFailure("permerror", "invalid_selector");
    }
    if (algorithm !== "rsa-sha256" && algorithm !== "ed25519-sha256") {
      throw new DkimFailure("permerror", "unsupported_algorithm");
    }
  } catch (error) {
    return failure(
      error instanceof DkimFailure ? error.status : "permerror",
      error instanceof DkimFailure ? error.reason : "invalid_signature_tags"
    );
  }
  const details = { domain, selector, algorithm };
  let dns: DkimTxtResult;
  try {
    dns = await options.resolveTxt(`${selector}._domainkey.${domain}`);
  } catch {
    return failure("temperror", "dns_lookup_failed", details);
  }
  let keyTags: Map<string, string>;
  let publicKey: Uint8Array;
  try {
    keyTags = selectKeyRecord(dns.records);
    const services = (keyTags.get("s") ?? "*")
      .toLowerCase()
      .split(":")
      .map((service) => service.trim());
    if (!services.includes("*") && !services.includes("email")) {
      throw new DkimFailure("permerror", "email_service_not_allowed");
    }
    const hashes = keyTags
      .get("h")
      ?.toLowerCase()
      .split(":")
      .map((hash) => hash.trim());
    if (hashes !== undefined && !hashes.includes("sha256")) {
      throw new DkimFailure("permerror", "sha256_hash_not_allowed");
    }
    const keyType = (keyTags.get("k") ?? "rsa").toLowerCase();
    if (
      (algorithm === "ed25519-sha256" && keyType !== "ed25519") ||
      (algorithm === "rsa-sha256" && keyType !== "rsa")
    ) {
      throw new DkimFailure("permerror", "key_algorithm_mismatch");
    }
    const encodedKey = keyTags.get("p");
    if (encodedKey === undefined) throw new DkimFailure("permerror", "missing_p_tag");
    if (encodedKey === "") throw new DkimFailure("fail", "key_revoked");
    publicKey = parseBase64(encodedKey);
  } catch (error) {
    return failure(
      error instanceof DkimFailure ? error.status : "permerror",
      error instanceof DkimFailure ? error.reason : "invalid_key_record",
      { ...details, dnssec: dns.ad }
    );
  }
  try {
    const canon = tags.get("c") ?? "simple/simple";
    const canonicalization = canon.split("/");
    if (
      canonicalization.length > 2 ||
      !["simple", "relaxed"].includes(canonicalization[0] ?? "") ||
      !["simple", "relaxed"].includes(canonicalization[1] ?? canonicalization[0] ?? "")
    ) {
      throw new DkimFailure("permerror", "invalid_canonicalization");
    }
    const headerMode = (canonicalization[0] ?? "simple") as DkimCanonicalization;
    const bodyMode = (canonicalization[1] ?? "simple") as DkimCanonicalization;
    const time = options.now ?? Math.floor(Date.now() / 1000);
    const signingTimeText = tags.get("t");
    const expiryText = tags.get("x");
    const signingTime =
      signingTimeText === undefined ? undefined : parseUnsigned(signingTimeText, "t");
    const expiry = expiryText === undefined ? undefined : parseUnsigned(expiryText, "x");
    if (
      (signingTime !== undefined && signingTime > time + 300) ||
      (expiry !== undefined && signingTime !== undefined && expiry <= signingTime)
    ) {
      return failure("fail", "invalid_signature_time", { ...details, dnssec: dns.ad });
    }
    if (expiry !== undefined && expiry <= time) {
      return failure("fail", "signature_expired", { ...details, dnssec: dns.ad });
    }
    const bodyHash = parseBase64(requiredTag(tags, "bh"));
    let body = canonicalizeDkimBody(message.body, bodyMode);
    const lengthTag = tags.get("l");
    let partial = false;
    if (lengthTag !== undefined) {
      const length = parseUnsigned(lengthTag, "l");
      if (length > body.length) {
        return failure("fail", "body_length_exceeds_canonical_body", {
          ...details,
          dnssec: dns.ad
        });
      }
      if (length < body.length) {
        partial = true;
        body = body.slice(0, length);
      }
    }
    const actualBodyHash = sha256(body);
    if (
      actualBodyHash.length !== bodyHash.length ||
      actualBodyHash.some((byte, index) => byte !== bodyHash[index])
    ) {
      return failure("fail", "body_hash_mismatch", { ...details, dnssec: dns.ad });
    }
    if (partial && options.partialBody !== true) {
      return failure("fail", "partial_body_not_allowed", { ...details, dnssec: dns.ad });
    }
    const headerNames = requiredTag(tags, "h")
      .split(":")
      .map((name) => name.trim().toLowerCase())
      .filter(Boolean);
    if (!headerNames.includes("from")) {
      return failure("permerror", "from_not_signed", { ...details, dnssec: dns.ad });
    }
    const signingBytes = signedHeaders(
      raw,
      message.headers,
      signatureField,
      headerNames,
      headerMode
    );
    const signature = parseBase64(requiredTag(tags, "b"));
    const keyType = (keyTags.get("k") ?? "rsa").toLowerCase();
    const warnings: string[] = [];
    let valid = false;
    if (algorithm === "ed25519-sha256") {
      if (publicKey.length !== 32 || signature.length !== 64) {
        return failure("permerror", "invalid_ed25519_key_or_signature", {
          ...details,
          dnssec: dns.ad
        });
      }
      valid = ed25519.verify(signature, sha256(signingBytes), publicKey);
    } else if (keyType === "rsa") {
      const cryptoProvider = globalThis.crypto;
      if (cryptoProvider?.subtle === undefined) {
        return failure("temperror", "webcrypto_unavailable", { ...details, dnssec: dns.ad });
      }
      const imported = await cryptoProvider.subtle.importKey(
        "spki",
        arrayBuffer(publicKey),
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["verify"]
      );
      const modulusLength = (imported.algorithm as RsaHashedKeyAlgorithm).modulusLength;
      if (modulusLength < 1024) {
        return failure("permerror", "rsa_key_below_1024_bits", { ...details, dnssec: dns.ad });
      }
      if (modulusLength < 2048) warnings.push("rsa_key_below_2048_bits");
      valid = await cryptoProvider.subtle.verify(
        { name: "RSASSA-PKCS1-v1_5" },
        imported,
        arrayBuffer(signature),
        arrayBuffer(signingBytes)
      );
    }
    if (!valid) return failure("fail", "signature_mismatch", { ...details, dnssec: dns.ad });
    return {
      result: "pass",
      ...details,
      reason: partial ? "partial_body_verified" : "signature_verified",
      dnssec: dns.ad,
      ...(warnings.length > 0 ? { warnings } : {}),
      ...(partial ? { warnings: [...warnings, "partial_body_l_tag"] } : {})
    };
  } catch (error) {
    return failure(
      error instanceof DkimFailure ? error.status : "permerror",
      error instanceof DkimFailure ? error.reason : "verification_error",
      { ...details, dnssec: dns.ad }
    );
  }
}

function decodeDnsTxtRecord(value: string): string {
  const fragments = value.match(/"(?:\\.|[^"\\])*"|[^ ]+/gu);
  if (fragments === null) return value;
  return fragments
    .map((fragment) => {
      if (!fragment.startsWith('"') || !fragment.endsWith('"')) return fragment;
      return fragment.slice(1, -1).replace(/\\([0-9]{3}|.)/gu, (_match, escaped: string) => {
        if (/^[0-9]{3}$/u.test(escaped)) return String.fromCharCode(Number(escaped));
        return escaped;
      });
    })
    .join("");
}

export async function dohResolveTxt(
  name: string,
  fetchImpl: typeof fetch = fetch
): Promise<DkimTxtResult> {
  const url = new URL("https://cloudflare-dns.com/dns-query");
  url.searchParams.set("name", name);
  url.searchParams.set("type", "TXT");
  const response = await fetchImpl(url, {
    headers: { accept: "application/dns-json" }
  });
  if (!response.ok) throw new Error("DNS-over-HTTPS request failed");
  const payload: unknown = await response.json();
  if (payload === null || typeof payload !== "object") throw new Error("Invalid DNS response");
  const record = payload as { Status?: unknown; AD?: unknown; Answer?: unknown };
  if (record.Status !== 0) throw new Error("DNS lookup returned an error");
  const answers = Array.isArray(record.Answer) ? record.Answer : [];
  const records = answers.flatMap((answer) => {
    if (answer === null || typeof answer !== "object") return [];
    const recordAnswer = answer as { type?: unknown; data?: unknown };
    if (recordAnswer.type !== 16) return [];
    const data = recordAnswer.data;
    return typeof data === "string" ? [decodeDnsTxtRecord(data)] : [];
  });
  return { records, ad: record.AD === true };
}

export function dkimBase64(bytes: Uint8Array): string {
  return encodeBase64(bytes);
}

export function dkimUtf8(value: string): Uint8Array {
  return encoder.encode(value);
}
