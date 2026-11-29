import {
  IDENTITY,
  add,
  decodeElementHex,
  decodeScalarHex,
  encodeElementHex,
  encodeScalarHex,
  equal,
  multiply,
  multiplyBase,
  scalarAdd,
  scalarDivide,
  scalarMul,
  subtract
} from "./group.js";
import { randomScalar } from "./group.js";
import type { Element, RandomBytes } from "./group.js";
import type { Ballot } from "./ballot.js";
import type { BallotManifest } from "./manifest.js";
import { exactKeys, isRecord } from "./json.js";
import { Hs, TAGS } from "./transcript.js";
import type { TranscriptItem } from "./transcript.js";

export interface Aggregate {
  counted: number;
  values: Map<string, Map<string, { A: Element; B: Element }>>;
}

export interface AggregateAccumulator {
  add(ballot: Ballot): void;
  finish(): Aggregate;
}

export interface PartialDecryption {
  q: string;
  o: string;
  D: string;
  proof: { c: string; u: string };
}

export interface PartialDecryptionBody {
  index: number;
  decryptions: PartialDecryption[];
}

function emptyValues(manifest: BallotManifest): Aggregate["values"] {
  const values = new Map<string, Map<string, { A: Element; B: Element }>>();
  for (const question of manifest.questions) {
    values.set(
      question.id,
      new Map(question.options.map((option) => [option.id, { A: IDENTITY, B: IDENTITY }]))
    );
  }
  return values;
}

export function aggregateLastBallots(
  manifest: BallotManifest,
  ballots: readonly Ballot[]
): Aggregate {
  const last = new Map<string, Ballot>();
  for (const ballot of ballots) last.set(ballot.credential, ballot);
  const accumulator = createAggregateAccumulator(manifest);
  for (const ballot of last.values()) accumulator.add(ballot);
  return accumulator.finish();
}

export function createAggregateAccumulator(manifest: BallotManifest): AggregateAccumulator {
  const values = emptyValues(manifest);
  let counted = 0;
  return {
    add(ballot) {
      counted += 1;
      for (const answer of ballot.answers) {
        const row = values.get(answer.q);
        if (row === undefined) throw new TypeError("Unknown ballot question");
        for (const choice of answer.choices) {
          const previous = row.get(choice.o);
          if (previous === undefined) throw new TypeError("Unknown ballot option");
          row.set(choice.o, {
            A: add(previous.A, decodeElementHex(choice.alpha)),
            B: add(previous.B, decodeElementHex(choice.beta))
          });
        }
      }
    },
    finish() {
      return { counted, values };
    }
  };
}

function cpChallenge(
  manifestDigest: Uint8Array,
  publicKey: Element,
  index: number,
  question: string,
  option: string,
  verificationKey: Element,
  A: Element,
  D: Element,
  a: Element,
  b: Element
): bigint {
  const items: TranscriptItem[] = [
    { type: "bytes", value: manifestDigest },
    { type: "element", value: publicKey },
    { type: "uint", value: index },
    { type: "string", value: question },
    { type: "string", value: option },
    { type: "element", value: verificationKey },
    { type: "element", value: A },
    { type: "element", value: D },
    { type: "element", value: a },
    { type: "element", value: b }
  ];
  return Hs(TAGS.decrypt, items);
}

export function createPartialDecryption(
  manifestDigest: Uint8Array,
  publicKey: Element,
  index: number,
  secretShare: bigint,
  verificationKey: Element,
  question: string,
  option: string,
  A: Element,
  rng: RandomBytes
): PartialDecryption {
  const D = multiply(A, secretShare);
  const w = randomScalar(rng);
  const a = multiplyBase(w);
  const b = multiply(A, w);
  const c = cpChallenge(
    manifestDigest,
    publicKey,
    index,
    question,
    option,
    verificationKey,
    A,
    D,
    a,
    b
  );
  const u = scalarAdd(w, scalarMul(c, secretShare));
  return {
    q: question,
    o: option,
    D: encodeElementHex(D),
    proof: { c: encodeScalarHex(c), u: encodeScalarHex(u) }
  };
}

export function createPartialDecryptionBody(
  manifestDigest: Uint8Array,
  publicKey: Element,
  index: number,
  secretShare: bigint,
  verificationKey: Element,
  manifest: BallotManifest,
  aggregate: Aggregate,
  rng: RandomBytes
): PartialDecryptionBody {
  const decryptions: PartialDecryption[] = [];
  for (const question of manifest.questions) {
    for (const option of question.options) {
      const item = aggregate.values.get(question.id)?.get(option.id);
      if (item === undefined) throw new TypeError("Missing aggregate");
      decryptions.push(
        createPartialDecryption(
          manifestDigest,
          publicKey,
          index,
          secretShare,
          verificationKey,
          question.id,
          option.id,
          item.A,
          rng
        )
      );
    }
  }
  return { index, decryptions };
}

export function verifyPartialDecryption(
  manifestDigest: Uint8Array,
  publicKey: Element,
  index: number,
  verificationKey: Element,
  question: string,
  option: string,
  A: Element,
  input: unknown
): Element | null {
  if (
    !isRecord(input) ||
    !exactKeys(input, ["q", "o", "D", "proof"]) ||
    input.q !== question ||
    input.o !== option ||
    typeof input.D !== "string" ||
    !isRecord(input.proof) ||
    !exactKeys(input.proof, ["c", "u"])
  ) {
    return null;
  }
  try {
    const D = decodeElementHex(input.D);
    const c = decodeScalarHex(input.proof.c);
    const u = decodeScalarHex(input.proof.u);
    const a = add(multiplyBase(u), multiply(verificationKey, -c));
    const b = add(multiply(A, u), multiply(D, -c));
    return c ===
      cpChallenge(manifestDigest, publicKey, index, question, option, verificationKey, A, D, a, b)
      ? D
      : null;
  } catch {
    return null;
  }
}

export function lagrangeCoefficient(index: number, subset: readonly number[]): bigint {
  let numerator = 1n;
  let denominator = 1n;
  for (const other of subset) {
    if (other === index) continue;
    numerator = scalarMul(numerator, BigInt(other));
    denominator = scalarMul(denominator, BigInt(other - index));
  }
  return scalarDivide(numerator, denominator);
}

export function discreteLogBounded(target: Element, maximum: number): number | null {
  if (!Number.isSafeInteger(maximum) || maximum < 0) return null;
  const width = Math.ceil(Math.sqrt(maximum + 1));
  const baby = new Map<string, number>();
  let point = IDENTITY;
  for (let j = 0; j < width; j += 1) {
    baby.set(encodeElementHex(point), j);
    point = add(point, multiplyBase(1n));
  }
  const giantStep = multiplyBase(BigInt(width));
  const negativeGiant = subtract(IDENTITY, giantStep);
  let candidate = target;
  for (let i = 0; i <= width; i += 1) {
    const j = baby.get(encodeElementHex(candidate));
    if (j !== undefined) {
      const value = i * width + j;
      if (value <= maximum && equal(multiplyBase(BigInt(value)), target)) return value;
    }
    candidate = add(candidate, negativeGiant);
  }
  return null;
}

export function recoverOptionTally(
  B: Element,
  partials: ReadonlyMap<number, Element>,
  subset: readonly number[],
  maximum: number
): number | null {
  if (subset.length === 0 || new Set(subset).size !== subset.length) return null;
  let decrypted = IDENTITY;
  for (const index of subset) {
    const D = partials.get(index);
    if (D === undefined) return null;
    decrypted = add(decrypted, multiply(D, lagrangeCoefficient(index, subset)));
  }
  const message = subtract(B, decrypted);
  return discreteLogBounded(message, maximum);
}

export function verifyResultTotals(
  aggregate: Aggregate,
  manifest: BallotManifest,
  partials: ReadonlyMap<string, ReadonlyMap<string, ReadonlyMap<number, Element>>>,
  result: unknown
): Record<string, Record<string, number>> | null {
  if (
    !isRecord(result) ||
    !exactKeys(result, ["counted", "totals", "trustees"]) ||
    result.counted !== aggregate.counted ||
    !Array.isArray(result.trustees) ||
    !isRecord(result.totals)
  ) {
    return null;
  }
  const subset = result.trustees;
  if (
    subset.length !== manifest.trustees.k ||
    subset.some(
      (value) =>
        !Number.isSafeInteger(value) ||
        (value as number) < 1 ||
        (value as number) > manifest.trustees.n
    ) ||
    subset.some((value, index) => index > 0 && (subset[index - 1] as number) >= (value as number))
  ) {
    return null;
  }
  const totals = new Map<string, Map<string, number>>();
  for (const question of manifest.questions) {
    if (!Object.hasOwn(result.totals, question.id)) return null;
    const resultQuestion = result.totals[question.id];
    const aggregateQuestion = aggregate.values.get(question.id);
    const partialQuestion = partials.get(question.id);
    if (
      !isRecord(resultQuestion) ||
      aggregateQuestion === undefined ||
      partialQuestion === undefined
    )
      return null;
    if (
      !exactKeys(
        resultQuestion,
        question.options.map((option) => option.id)
      )
    )
      return null;
    const row = new Map<string, number>();
    for (const option of question.options) {
      if (!Object.hasOwn(resultQuestion, option.id)) return null;
      const item = aggregateQuestion.get(option.id);
      const optionPartials = partialQuestion.get(option.id);
      const claimed = resultQuestion[option.id];
      if (item === undefined || optionPartials === undefined || !Number.isSafeInteger(claimed))
        return null;
      const recovered = recoverOptionTally(
        item.B,
        optionPartials,
        subset as number[],
        aggregate.counted
      );
      if (recovered === null || recovered !== claimed) return null;
      row.set(option.id, recovered);
    }
    totals.set(question.id, row);
  }
  if (
    !exactKeys(
      result.totals,
      manifest.questions.map((question) => question.id)
    )
  )
    return null;
  return Object.fromEntries(
    [...totals].map(([questionId, row]) => [questionId, Object.fromEntries(row)])
  );
}
