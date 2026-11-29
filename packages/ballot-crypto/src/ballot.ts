import { ed25519 } from "@noble/curves/ed25519.js";
import { decodeHex, encodeHex, jcsBytes } from "@driped/proof";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  add,
  decodeElementHex,
  decodeScalarHex,
  encodeElementHex,
  encodeScalarHex,
  equal,
  multiply,
  multiplyBase,
  randomNonzeroScalar,
  randomScalar,
  scalarAdd,
  scalarSub,
  sumPoints
} from "./group.js";
import type { Element, RandomBytes } from "./group.js";
import type { BallotManifest } from "./manifest.js";
import { assertSafeJson, exactKeys, isRecord } from "./json.js";
import { Hs, TAGS } from "./transcript.js";
import type { TranscriptItem } from "./transcript.js";

export interface RangeProofItem {
  c: string;
  u: string;
}

export interface EncryptedChoice {
  o: string;
  alpha: string;
  beta: string;
  proof: RangeProofItem[];
}

export interface BallotAnswer {
  q: string;
  choices: EncryptedChoice[];
  sumProof: RangeProofItem[];
}

export interface Ballot {
  v: 1;
  election: string;
  credential: string;
  prev: string;
  answers: BallotAnswer[];
  sig: string;
}

export type VoteSelection = Record<string, string[]>;

interface Ciphertext {
  alpha: Element;
  beta: Element;
  randomness: bigint;
  value: number;
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const length = parts.reduce((sum, part) => sum + part.length, 0);
  const output = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

function encodePointList(points: readonly Element[]): Element {
  return sumPoints(points);
}

function encryptBit(value: number, publicKey: Element, rng: RandomBytes): Ciphertext {
  if (value !== 0 && value !== 1) throw new RangeError("Ballot option value must be 0 or 1");
  const randomness = randomNonzeroScalar(rng);
  return {
    alpha: multiplyBase(randomness),
    beta: add(multiply(publicKey, randomness), multiplyBase(BigInt(value))),
    randomness,
    value
  };
}

interface Commitments {
  a: Element;
  b: Element;
}

function proofChallenge(
  tag: string,
  manifestDigest: Uint8Array,
  publicKey: Element,
  credential: Uint8Array,
  question: string,
  option: string,
  alpha: Element,
  beta: Element,
  values: readonly number[],
  commitments: readonly Commitments[]
): bigint {
  const items: TranscriptItem[] = [
    { type: "bytes", value: manifestDigest },
    { type: "element", value: publicKey },
    { type: "bytes", value: credential },
    { type: "string", value: question },
    { type: "string", value: option },
    { type: "element", value: alpha },
    { type: "element", value: beta }
  ];
  for (let index = 0; index < values.length; index += 1) {
    const commitment = commitments[index];
    if (commitment === undefined) throw new TypeError("Missing proof commitment");
    items.push(
      { type: "uint", value: values[index] ?? 0 },
      { type: "element", value: commitment.a },
      { type: "element", value: commitment.b }
    );
  }
  return Hs(tag, items);
}

function proveRange(
  tag: string,
  manifestDigest: Uint8Array,
  publicKey: Element,
  credential: Uint8Array,
  question: string,
  option: string,
  alpha: Element,
  beta: Element,
  randomness: bigint,
  plaintext: number,
  values: readonly number[],
  rng: RandomBytes
): RangeProofItem[] {
  const witness = randomScalar(rng);
  const commitments: Commitments[] = [];
  const challenges = new Map<number, bigint>();
  const responses = new Map<number, bigint>();

  for (const value of values) {
    if (value === plaintext) {
      commitments.push({ a: multiplyBase(witness), b: multiply(publicKey, witness) });
    } else {
      const c = randomScalar(rng);
      const u = randomScalar(rng);
      const a = add(multiplyBase(u), multiply(alpha, -c));
      const betaMinusValue = add(beta, multiplyBase(-BigInt(value)));
      const b = add(multiply(publicKey, u), multiply(betaMinusValue, -c));
      commitments.push({ a, b });
      challenges.set(value, c);
      responses.set(value, u);
    }
  }

  const challenge = proofChallenge(
    tag,
    manifestDigest,
    publicKey,
    credential,
    question,
    option,
    alpha,
    beta,
    values,
    commitments
  );
  let fakeChallenge = 0n;
  for (const [value, c] of challenges) {
    fakeChallenge = scalarAdd(fakeChallenge, c);
    challenges.set(value, c);
  }
  const trueChallenge = scalarSub(challenge, fakeChallenge);
  const proof = values.map((value) => {
    if (value === plaintext) {
      return {
        c: encodeScalarHex(trueChallenge),
        u: encodeScalarHex(scalarAdd(witness, trueChallenge * randomness))
      };
    }
    return {
      c: encodeScalarHex(challenges.get(value) ?? 0n),
      u: encodeScalarHex(responses.get(value) ?? 0n)
    };
  });
  return proof;
}

export function verifyRangeProof(
  tag: string,
  manifestDigest: Uint8Array,
  publicKey: Element,
  credential: Uint8Array,
  question: string,
  option: string,
  alpha: Element,
  beta: Element,
  proof: unknown,
  values: readonly number[]
): boolean {
  if (!Array.isArray(proof) || proof.length !== values.length) return false;
  try {
    const commitments: Commitments[] = [];
    let sum = 0n;
    for (let index = 0; index < values.length; index += 1) {
      const item = proof[index];
      if (!isRecord(item) || !exactKeys(item, ["c", "u"])) return false;
      const c = decodeScalarHex(item.c);
      const u = decodeScalarHex(item.u);
      const value = BigInt(values[index] ?? 0);
      const a = add(multiplyBase(u), multiply(alpha, -c));
      const betaMinusValue = add(beta, multiplyBase(-value));
      const b = add(multiply(publicKey, u), multiply(betaMinusValue, -c));
      commitments.push({ a, b });
      sum = scalarAdd(sum, c);
    }
    return (
      sum ===
      proofChallenge(
        tag,
        manifestDigest,
        publicKey,
        credential,
        question,
        option,
        alpha,
        beta,
        values,
        commitments
      )
    );
  } catch {
    return false;
  }
}

function unsignedBallot(ballot: Omit<Ballot, "sig">): Omit<Ballot, "sig"> {
  return ballot;
}

function ballotSignatureMessage(
  manifestDigest: Uint8Array,
  ballot: Omit<Ballot, "sig">
): Uint8Array {
  return concat(
    new TextEncoder().encode("glass-ballot/v1/ballot\n"),
    manifestDigest,
    sha256(jcsBytes(unsignedBallot(ballot)))
  );
}

export interface BallotCreationProgress {
  completed: number;
  total: number;
  question: string;
  option: string;
}

export interface BallotCreation {
  ballot: Ballot;
  reveal: BallotReveal[];
}

export function createBallotWithReveal(
  manifest: BallotManifest,
  publicKey: Element,
  credentialSeed: Uint8Array,
  selection: VoteSelection,
  rng: RandomBytes,
  prev = "",
  onProgress?: (progress: BallotCreationProgress) => void
): BallotCreation {
  if (credentialSeed.length !== 32) throw new TypeError("Credential seed must be 32 bytes");
  if (prev !== "" && !/^[0-9a-f]{64}$(?![\s\S])/.test(prev)) {
    throw new TypeError("Previous tracker must be empty or lowercase SHA-256 hex");
  }
  const digest = sha256(jcsBytes(manifest));
  const publicCredential = ed25519.getPublicKey(credentialSeed);
  const reveal: BallotReveal[] = [];
  const totalOptions = manifest.questions.reduce(
    (sum, question) => sum + question.options.length,
    0
  );
  let completed = 0;
  const answers: BallotAnswer[] = manifest.questions.map((question) => {
    const selected = Object.hasOwn(selection, question.id) ? selection[question.id] : undefined;
    if (!Array.isArray(selected) || new Set(selected).size !== selected.length) {
      throw new TypeError(`Invalid selection for ${question.id}`);
    }
    const selectedSet = new Set(selected);
    const ciphertexts: Ciphertext[] = [];
    const choices = question.options.map((option) => {
      const value = selectedSet.has(option.id) ? 1 : 0;
      const ciphertext = encryptBit(value, publicKey, rng);
      ciphertexts.push(ciphertext);
      const proof = proveRange(
        TAGS.ballotRange,
        digest,
        publicKey,
        publicCredential,
        question.id,
        option.id,
        ciphertext.alpha,
        ciphertext.beta,
        ciphertext.randomness,
        value,
        [0, 1],
        rng
      );
      completed += 1;
      onProgress?.({ completed, total: totalOptions, question: question.id, option: option.id });
      return {
        o: option.id,
        alpha: encodeElementHex(ciphertext.alpha),
        beta: encodeElementHex(ciphertext.beta),
        proof
      };
    });
    reveal.push({
      q: question.id,
      choices: ciphertexts.map((ciphertext, index) => {
        const option = question.options[index];
        if (option === undefined) throw new TypeError("Missing ballot option");
        return {
          o: option.id,
          randomness: encodeScalarHex(ciphertext.randomness),
          value: ciphertext.value
        };
      })
    });
    if (selectedSet.size < question.min || selectedSet.size > question.max) {
      throw new RangeError(`Selection is outside the bounds for ${question.id}`);
    }
    for (const option of selectedSet) {
      if (!question.options.some((candidate) => candidate.id === option)) {
        throw new TypeError(`Unknown option ${option} for ${question.id}`);
      }
    }
    const alpha = encodePointList(ciphertexts.map((ciphertext) => ciphertext.alpha));
    const beta = encodePointList(ciphertexts.map((ciphertext) => ciphertext.beta));
    const randomness = ciphertexts.reduce(
      (sum, ciphertext) => scalarAdd(sum, ciphertext.randomness),
      0n
    );
    const total = ciphertexts.reduce((sum, ciphertext) => sum + ciphertext.value, 0);
    return {
      q: question.id,
      choices,
      sumProof: proveRange(
        TAGS.ballotSum,
        digest,
        publicKey,
        publicCredential,
        question.id,
        "__sum__",
        alpha,
        beta,
        randomness,
        total,
        Array.from({ length: question.max - question.min + 1 }, (_, index) => question.min + index),
        rng
      )
    };
  });
  const unsigned = {
    v: 1 as const,
    election: manifest.id,
    credential: encodeHex(publicCredential),
    prev,
    answers
  };
  const sig = ed25519.sign(ballotSignatureMessage(digest, unsigned), credentialSeed);
  return { ballot: { ...unsigned, sig: encodeHex(sig) }, reveal };
}

export function createBallot(
  manifest: BallotManifest,
  publicKey: Element,
  credentialSeed: Uint8Array,
  selection: VoteSelection,
  rng: RandomBytes,
  prev = ""
): Ballot {
  return createBallotWithReveal(manifest, publicKey, credentialSeed, selection, rng, prev).ballot;
}

function strictBallot(ballot: unknown, manifest: BallotManifest): ballot is Ballot {
  if (
    !isRecord(ballot) ||
    !exactKeys(ballot, ["v", "election", "credential", "prev", "answers", "sig"])
  ) {
    return false;
  }
  if (
    ballot.v !== 1 ||
    ballot.election !== manifest.id ||
    typeof ballot.credential !== "string" ||
    !/^[0-9a-f]{64}$(?![\s\S])/.test(ballot.credential) ||
    typeof ballot.prev !== "string" ||
    (ballot.prev !== "" && !/^[0-9a-f]{64}$(?![\s\S])/.test(ballot.prev)) ||
    typeof ballot.sig !== "string" ||
    !/^[0-9a-f]{128}$(?![\s\S])/.test(ballot.sig) ||
    !Array.isArray(ballot.answers) ||
    ballot.answers.length !== manifest.questions.length
  ) {
    return false;
  }
  for (let qIndex = 0; qIndex < manifest.questions.length; qIndex += 1) {
    const question = manifest.questions[qIndex];
    const answer = ballot.answers[qIndex];
    if (
      question === undefined ||
      !isRecord(answer) ||
      !exactKeys(answer, ["q", "choices", "sumProof"]) ||
      answer.q !== question.id ||
      !Array.isArray(answer.choices) ||
      answer.choices.length !== question.options.length ||
      !Array.isArray(answer.sumProof)
    ) {
      return false;
    }
    for (let oIndex = 0; oIndex < question.options.length; oIndex += 1) {
      const option = question.options[oIndex];
      const choice = answer.choices[oIndex];
      if (
        option === undefined ||
        !isRecord(choice) ||
        !exactKeys(choice, ["o", "alpha", "beta", "proof"]) ||
        choice.o !== option.id ||
        typeof choice.alpha !== "string" ||
        !/^[0-9a-f]{64}$(?![\s\S])/.test(choice.alpha) ||
        typeof choice.beta !== "string" ||
        !/^[0-9a-f]{64}$(?![\s\S])/.test(choice.beta) ||
        !Array.isArray(choice.proof) ||
        choice.proof.length !== 2
      ) {
        return false;
      }
    }
  }
  return true;
}

export function verifyBallot(
  manifest: BallotManifest,
  publicKey: Element,
  ballot: unknown,
  credentials: ReadonlySet<string>
): ballot is Ballot {
  try {
    assertSafeJson(ballot);
    if (!strictBallot(ballot, manifest) || !credentials.has(ballot.credential)) return false;
    const publicCredential = decodeHex(ballot.credential);
    const sig = decodeHex(ballot.sig);
    const unsigned = {
      v: ballot.v,
      election: ballot.election,
      credential: ballot.credential,
      prev: ballot.prev,
      answers: ballot.answers
    };
    const digest = sha256(jcsBytes(manifest));
    if (
      !ed25519.verify(sig, ballotSignatureMessage(digest, unsigned), publicCredential, {
        zip215: false
      })
    ) {
      return false;
    }

    for (let qIndex = 0; qIndex < manifest.questions.length; qIndex += 1) {
      const question = manifest.questions[qIndex];
      const answer = ballot.answers[qIndex];
      if (question === undefined || answer === undefined) return false;
      const alphaPoints: Element[] = [];
      const betaPoints: Element[] = [];
      for (let oIndex = 0; oIndex < question.options.length; oIndex += 1) {
        const option = question.options[oIndex];
        const choice = answer.choices[oIndex];
        if (option === undefined || choice === undefined) return false;
        const alpha = decodeElementHex(choice.alpha, true);
        const beta = decodeElementHex(choice.beta);
        alphaPoints.push(alpha);
        betaPoints.push(beta);
        if (
          !verifyRangeProof(
            TAGS.ballotRange,
            digest,
            publicKey,
            publicCredential,
            question.id,
            option.id,
            alpha,
            beta,
            choice.proof,
            [0, 1]
          )
        ) {
          return false;
        }
      }
      if (
        !verifyRangeProof(
          TAGS.ballotSum,
          digest,
          publicKey,
          publicCredential,
          question.id,
          "__sum__",
          encodePointList(alphaPoints),
          encodePointList(betaPoints),
          answer.sumProof,
          Array.from(
            { length: question.max - question.min + 1 },
            (_, index) => question.min + index
          )
        )
      ) {
        return false;
      }
    }
    return true;
  } catch {
    return false;
  }
}

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32(bytes: Uint8Array): string {
  let bits = 0;
  let buffer = 0;
  let output = "";
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      output += BASE32[(buffer >>> bits) & 31] ?? "";
    }
  }
  if (bits > 0) output += BASE32[(buffer << (5 - bits)) & 31] ?? "";
  return output;
}

export function ballotTracker(ballot: Ballot): string {
  const digest = sha256(concat(new TextEncoder().encode(TAGS.tracker), jcsBytes(ballot)));
  return (
    base32(digest)
      .match(/.{1,4}/g)
      ?.join(" ") ?? ""
  );
}

export function ballotTrackerDigest(ballot: Ballot): string {
  return encodeHex(sha256(concat(new TextEncoder().encode(TAGS.tracker), jcsBytes(ballot))));
}

export interface BallotReveal {
  q: string;
  choices: Array<{ o: string; randomness: string; value: number }>;
}

export function verifyBallotReveal(
  manifest: BallotManifest,
  publicKey: Element,
  ballot: Ballot,
  reveal: readonly BallotReveal[]
): boolean {
  try {
    if (reveal.length !== manifest.questions.length) return false;
    const digest = sha256(jcsBytes(manifest));
    const credential = decodeHex(ballot.credential);
    for (let qIndex = 0; qIndex < manifest.questions.length; qIndex += 1) {
      const question = manifest.questions[qIndex];
      const answer = ballot.answers[qIndex];
      const revealed = reveal[qIndex];
      if (
        question === undefined ||
        answer === undefined ||
        revealed === undefined ||
        revealed.q !== question.id ||
        revealed.choices.length !== question.options.length
      ) {
        return false;
      }
      for (let oIndex = 0; oIndex < question.options.length; oIndex += 1) {
        const option = question.options[oIndex];
        const choice = answer.choices[oIndex];
        const opened = revealed.choices[oIndex];
        if (
          option === undefined ||
          choice === undefined ||
          opened === undefined ||
          opened.o !== option.id
        )
          return false;
        const randomness = decodeScalarHex(opened.randomness);
        const value = opened.value;
        const alpha = decodeElementHex(choice.alpha, true);
        const beta = decodeElementHex(choice.beta);
        if (
          !equal(alpha, multiplyBase(randomness)) ||
          !equal(beta, add(multiply(publicKey, randomness), multiplyBase(BigInt(value)))) ||
          !verifyRangeProof(
            TAGS.ballotRange,
            digest,
            publicKey,
            credential,
            question.id,
            option.id,
            alpha,
            beta,
            choice.proof,
            [0, 1]
          )
        ) {
          return false;
        }
      }
    }
    return true;
  } catch {
    return false;
  }
}
