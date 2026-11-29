import { jcsBytes } from "@driped/proof";
import { HttpFailure, hasExactKeys, isRecord } from "@driped/worker-kit";
import type { LogMode } from "./types.js";

const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;
const EVENT_KEYS = ["id", "actor", "action", "resource", "ts", "subject", "source", "seq", "meta"];
const COMMIT_KEYS = ["id", "c", "t", "source", "seq"];

export interface HostedEvent extends Record<string, unknown> {
  actor: string;
  action: string;
  resource: string;
  ts: number;
  subject?: string;
  source?: string;
  seq?: number;
  meta?: Record<string, unknown>;
  id?: string;
}

export interface CommitEvent {
  id?: string;
  c: string;
  t: number;
  source?: string;
  seq?: number;
}

function validString(
  value: unknown,
  maximum: number,
  required = false
): value is string | undefined {
  if (value === undefined && !required) return true;
  return typeof value === "string" && value.length > 0 && value.length <= maximum;
}

function validOptionalSequence(value: unknown): value is number | undefined {
  return value === undefined || (Number.isSafeInteger(value) && (value as number) >= 0);
}

export function parseEventBody(value: unknown, mode: LogMode): Array<HostedEvent | CommitEvent> {
  const rows: unknown[] = Array.isArray(value)
    ? value
    : isRecord(value) && hasExactKeys(value, ["events"]) && Array.isArray(value.events)
      ? value.events
      : [value];
  if (rows.length < 1 || rows.length > 1000) throw new HttpFailure(400, "invalid_events");
  return rows.map((raw) => parseEvent(raw, mode));
}

function parseEvent(raw: unknown, mode: LogMode): HostedEvent | CommitEvent {
  if (!isRecord(raw)) throw new HttpFailure(400, "invalid_event");
  if (mode === "hosted") {
    const allowed = EVENT_KEYS.filter((key) => Object.hasOwn(raw, key));
    if (
      !hasExactKeys(raw, allowed) ||
      !validString(raw.actor, 256, true) ||
      !validString(raw.action, 128, true) ||
      !validString(raw.resource, 512, true) ||
      !Number.isSafeInteger(raw.ts) ||
      (raw.ts as number) < 0 ||
      !validString(raw.subject, 256) ||
      !validString(raw.source, 64) ||
      !validOptionalSequence(raw.seq) ||
      (raw.id !== undefined && (typeof raw.id !== "string" || !UUID_V4.test(raw.id))) ||
      (raw.meta !== undefined && (!isRecord(raw.meta) || jcsBytes(raw.meta).length > 8192))
    ) {
      throw new HttpFailure(400, "invalid_event");
    }
    try {
      jcsBytes(raw);
    } catch {
      throw new HttpFailure(400, "invalid_event");
    }
    return raw as HostedEvent;
  }
  const allowed = COMMIT_KEYS.filter((key) => Object.hasOwn(raw, key));
  if (
    !hasExactKeys(raw, allowed) ||
    typeof raw.c !== "string" ||
    !/^[0-9a-f]{64}$/u.test(raw.c) ||
    !Number.isSafeInteger(raw.t) ||
    (raw.t as number) < 0 ||
    !validString(raw.source, 64) ||
    !validOptionalSequence(raw.seq) ||
    (raw.id !== undefined && (typeof raw.id !== "string" || !UUID_V4.test(raw.id)))
  ) {
    throw new HttpFailure(400, "invalid_event");
  }
  return raw as unknown as CommitEvent;
}

export function parseLimit(
  value: string | undefined,
  defaultValue: number,
  maximum: number
): number {
  if (value === undefined) return defaultValue;
  if (!/^(0|[1-9][0-9]*)$/u.test(value)) throw new HttpFailure(400, "invalid_query");
  const number = Number(value);
  if (!Number.isSafeInteger(number) || number < 1 || number > maximum) {
    throw new HttpFailure(400, "invalid_query");
  }
  return number;
}

export function parseTimestamp(value: string | undefined): number | undefined {
  if (value === undefined) return undefined;
  if (!/^(0|[1-9][0-9]*)$/u.test(value)) throw new HttpFailure(400, "invalid_query");
  const result = Number(value);
  if (!Number.isSafeInteger(result)) throw new HttpFailure(400, "invalid_query");
  return result;
}
