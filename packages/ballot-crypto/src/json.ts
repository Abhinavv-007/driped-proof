import { jcsBytes } from "@driped/proof";

export type JsonPrimitive = null | boolean | number | string;
export type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };

export function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function exactKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  return actual.length === expected.length && actual.every((key, index) => key === expected[index]);
}

export function assertSafeJson(
  value: unknown,
  active = new Set<object>()
): asserts value is JsonValue {
  if (value === null || typeof value === "string" || typeof value === "boolean") return;
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new TypeError("JSON numbers must be safe integers");
    return;
  }
  if (typeof value !== "object") throw new TypeError("Value is not JSON-compatible");
  if (active.has(value)) throw new TypeError("Cyclic values are not JSON");
  active.add(value);
  try {
    if (Array.isArray(value)) {
      if (Object.keys(value).length !== value.length) throw new TypeError("Invalid JSON array");
      for (const item of value) assertSafeJson(item, active);
      return;
    }
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new TypeError("Only plain objects are valid JSON values");
    }
    for (const key of Object.keys(value)) {
      assertSafeJson(key);
      assertSafeJson((value as Record<string, unknown>)[key], active);
    }
  } finally {
    active.delete(value);
  }
}

export function canonicalJsonBytes(value: unknown): Uint8Array {
  assertSafeJson(value);
  return jcsBytes(value);
}

export function assertExactKeys(
  value: unknown,
  keys: readonly string[],
  label: string
): asserts value is Record<string, unknown> {
  if (!isRecord(value) || !exactKeys(value, keys)) {
    throw new TypeError(`${label} has missing or unknown fields`);
  }
}

export function safeInteger(value: unknown, label: string, min = 0): number {
  if (!Number.isSafeInteger(value) || (value as number) < min) {
    throw new TypeError(`${label} must be a safe integer >= ${min}`);
  }
  return value as number;
}
