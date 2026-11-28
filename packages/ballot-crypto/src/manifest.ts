import { jcsBytes } from "@driped/proof";
import { sha256 } from "@noble/hashes/sha2.js";
import { assertSafeJson, exactKeys, isRecord } from "./json.js";

export interface BallotOption {
  id: string;
  label: string;
}

export interface BallotQuestion {
  id: string;
  title: string;
  min: number;
  max: number;
  options: BallotOption[];
}

export interface BallotManifest {
  v: 1;
  id: string;
  title: string;
  org: string;
  questions: BallotQuestion[];
  opens: number;
  closes: number;
  trustees: { n: number; k: number };
  trusteeNames: string[];
  voters: number;
  clientBundleHash: string;
}

function exactObject(
  value: unknown,
  keys: readonly string[],
  label: string
): Record<string, unknown> {
  if (!isRecord(value) || !exactKeys(value, keys)) {
    throw new TypeError(`${label} has missing or unknown fields`);
  }
  return value;
}

function safeInt(value: unknown, label: string, min = 0): number {
  if (!Number.isSafeInteger(value) || (value as number) < min) {
    throw new TypeError(`${label} must be a safe integer >= ${min}`);
  }
  return value as number;
}

function boundedString(value: unknown, label: string, min: number, max: number): string {
  if (typeof value !== "string" || [...value].length < min || [...value].length > max) {
    throw new TypeError(`${label} must contain ${min}..${max} characters`);
  }
  return value;
}

function validId(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9_-]{1,32}$(?![\s\S])/.test(value);
}

function maximumBodySizes(
  electionId: string,
  questions: readonly { id: string; min: number; max: number; optionIds: readonly string[] }[],
  trusteeCount: number
): [cast: number, partialDecrypt: number] {
  const hex = "0".repeat(64);
  const proof = () => ({ c: hex, u: hex });
  const cast = {
    v: 1,
    election: electionId,
    credential: hex,
    prev: hex,
    answers: questions.map((question) => ({
      q: question.id,
      choices: question.optionIds.map((optionId) => ({
        o: optionId,
        alpha: hex,
        beta: hex,
        proof: [proof(), proof()]
      })),
      sumProof: Array.from({ length: question.max - question.min + 1 }, proof)
    })),
    sig: "0".repeat(128)
  };
  const partialDecrypt = {
    index: trusteeCount,
    decryptions: questions.flatMap((question) =>
      question.optionIds.map((optionId) => ({
        q: question.id,
        o: optionId,
        D: hex,
        proof: proof()
      }))
    )
  };
  return [jcsBytes(cast).length, jcsBytes(partialDecrypt).length];
}

export function validateManifest(value: unknown): asserts value is BallotManifest {
  assertSafeJson(value);
  const manifest = exactObject(
    value,
    [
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
    ],
    "Manifest"
  );
  if (
    manifest.v !== 1 ||
    typeof manifest.id !== "string" ||
    !/^[a-z0-9][a-z0-9-]{7,62}$(?![\s\S])/.test(manifest.id)
  ) {
    throw new TypeError("Invalid manifest version or id");
  }
  boundedString(manifest.title, "Manifest title", 1, 200);
  boundedString(manifest.org, "Manifest org", 0, 200);
  if (
    typeof manifest.clientBundleHash !== "string" ||
    !/^[0-9a-f]{64}$(?![\s\S])/.test(manifest.clientBundleHash)
  ) {
    throw new TypeError("Invalid client bundle hash");
  }
  const opens = safeInt(manifest.opens, "Manifest opens");
  const closes = safeInt(manifest.closes, "Manifest closes");
  if (opens >= closes) throw new TypeError("Manifest opens must precede closes");
  safeInt(manifest.voters, "Manifest voters", 1);

  const trustees = exactObject(manifest.trustees, ["n", "k"], "Manifest trustees");
  const n = safeInt(trustees.n, "Trustee count", 1);
  const k = safeInt(trustees.k, "Trustee threshold", 1);
  if (n > 7 || k > n) throw new TypeError("Invalid trustee threshold");
  if (!Array.isArray(manifest.trusteeNames) || manifest.trusteeNames.length !== n) {
    throw new TypeError("Trustee names must match trustee count");
  }
  if (manifest.trusteeNames.some((name) => typeof name !== "string")) {
    throw new TypeError("Trustee names must be strings");
  }

  if (
    !Array.isArray(manifest.questions) ||
    manifest.questions.length < 1 ||
    manifest.questions.length > 20
  ) {
    throw new TypeError("Manifest must have 1..20 questions");
  }
  const ids = new Set<string>();
  const questionShapes: Array<{
    id: string;
    min: number;
    max: number;
    optionIds: string[];
  }> = [];
  for (const [questionIndex, questionValue] of manifest.questions.entries()) {
    const question = exactObject(
      questionValue,
      ["id", "title", "min", "max", "options"],
      `Question ${questionIndex}`
    );
    if (!validId(question.id) || ids.has(question.id))
      throw new TypeError("Invalid or duplicate question id");
    ids.add(question.id);
    if (typeof question.title !== "string") throw new TypeError("Question title must be a string");
    const min = safeInt(question.min, "Question min");
    const max = safeInt(question.max, "Question max");
    if (
      !Array.isArray(question.options) ||
      question.options.length < 2 ||
      question.options.length > 50
    ) {
      throw new TypeError("Question must have 2..50 options");
    }
    if (min > max || max > question.options.length) throw new TypeError("Invalid question bounds");
    const optionIds: string[] = [];
    for (const [optionIndex, optionValue] of question.options.entries()) {
      const option = exactObject(
        optionValue,
        ["id", "label"],
        `Option ${questionIndex}:${optionIndex}`
      );
      if (!validId(option.id) || ids.has(option.id))
        throw new TypeError("Invalid or duplicate option id");
      ids.add(option.id);
      optionIds.push(option.id);
      if (typeof option.label !== "string") throw new TypeError("Option label must be a string");
    }
    questionShapes.push({ id: question.id, min, max, optionIds });
  }
  const [castSize, partialDecryptSize] = maximumBodySizes(manifest.id, questionShapes, n);
  if (castSize >= 65_536 || partialDecryptSize >= 65_536) {
    throw new TypeError("Maximum cast or partial-decrypt body reaches 64 KiB");
  }
}

export function manifestHash(manifest: BallotManifest): Uint8Array {
  validateManifest(manifest);
  return sha256(jcsBytes(manifest));
}
