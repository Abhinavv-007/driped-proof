import { decodeBase64, encodeBase64 } from "@driped/proof";
import { sha512 } from "@noble/hashes/sha2.js";
import {
  add,
  bigIntToBytesLE,
  bytesToBigIntLE,
  decodeElementHex,
  decodeScalarHex,
  encodeElementHex,
  encodeScalar,
  encodeScalarHex,
  equal,
  multiply,
  multiplyBase,
  randomNonzeroScalar,
  randomScalar,
  SCALAR_ORDER,
  scalarAdd,
  scalarMul,
  sumPoints
} from "./group.js";
import type { Element, RandomBytes } from "./group.js";
import { manifestHash } from "./manifest.js";
import type { BallotManifest } from "./manifest.js";
import { H, Hs, TAGS } from "./transcript.js";

export interface CompactProof {
  c: string;
  u: string;
}

export interface TrusteeCommit {
  index: number;
  E: string;
  Epok: CompactProof;
  K: string[];
  pok: CompactProof[];
}

export interface TrusteeShareCiphertext {
  to: number;
  R: string;
  ct: string;
}

export interface TrusteeShares {
  index: number;
  shares: TrusteeShareCiphertext[];
}

export interface TrusteeSecrets {
  index: number;
  e: bigint;
  coefficients: bigint[];
}

function arrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return Uint8Array.from(bytes).buffer;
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

function u32be(value: number): Uint8Array {
  return Uint8Array.of(value >>> 24, value >>> 16, value >>> 8, value);
}

function proofOfKnowledge(
  manifestDigest: Uint8Array,
  index: number,
  j: number,
  publicPoint: Element,
  secret: bigint,
  rng: RandomBytes
): CompactProof {
  const w = randomScalar(rng);
  const h = multiplyBase(w);
  const challenge = Hs(TAGS.keygenPok, [
    { type: "bytes", value: manifestDigest },
    { type: "uint", value: index },
    { type: "uint", value: j },
    { type: "element", value: publicPoint },
    { type: "element", value: h }
  ]);
  return { c: encodeScalarHex(challenge), u: encodeScalarHex(scalarAdd(w, challenge * secret)) };
}

function verifyKnowledgeProof(
  manifestDigest: Uint8Array,
  index: number,
  j: number,
  publicPoint: Element,
  proof: CompactProof
): boolean {
  const c = decodeScalarHex(proof.c);
  const u = decodeScalarHex(proof.u);
  const h = add(multiplyBase(u), multiply(publicPoint, -c));
  const expected = Hs(TAGS.keygenPok, [
    { type: "bytes", value: manifestDigest },
    { type: "uint", value: index },
    { type: "uint", value: j },
    { type: "element", value: publicPoint },
    { type: "element", value: h }
  ]);
  return c === expected;
}

export function createTrustee(
  index: number,
  manifest: BallotManifest,
  rng: RandomBytes
): { secrets: TrusteeSecrets; commit: TrusteeCommit } {
  if (!Number.isSafeInteger(index) || index < 1 || index > manifest.trustees.n) {
    throw new RangeError("Trustee index is outside manifest");
  }
  const e = randomNonzeroScalar(rng);
  const coefficients = Array.from({ length: manifest.trustees.k }, () => randomNonzeroScalar(rng));
  const secrets = { index, e, coefficients };
  return { secrets, commit: createTrusteeCommit(secrets, manifest, rng) };
}

export function createTrusteeCommit(
  secrets: TrusteeSecrets,
  manifest: BallotManifest,
  rng: RandomBytes
): TrusteeCommit {
  if (
    !Number.isSafeInteger(secrets.index) ||
    secrets.index < 1 ||
    secrets.index > manifest.trustees.n ||
    secrets.coefficients.length !== manifest.trustees.k ||
    secrets.coefficients.some((coefficient) => coefficient < 0n || coefficient >= SCALAR_ORDER) ||
    secrets.e <= 0n ||
    secrets.e >= SCALAR_ORDER
  ) {
    throw new RangeError("Invalid trustee secrets");
  }
  const digest = manifestHash(manifest);
  const { index, e, coefficients } = secrets;
  const E = multiplyBase(e);
  const commitments = coefficients.map((coefficient) => multiplyBase(coefficient));
  return {
    index,
    E: encodeElementHex(E),
    Epok: proofOfKnowledge(digest, index, 255, E, e, rng),
    K: commitments.map(encodeElementHex),
    pok: commitments.map((point, j) =>
      proofOfKnowledge(digest, index, j, point, coefficients[j] ?? 0n, rng)
    )
  };
}

function validateCommitShape(commit: unknown, manifest: BallotManifest): commit is TrusteeCommit {
  if (commit === null || typeof commit !== "object" || Array.isArray(commit)) return false;
  const value = commit as Record<string, unknown>;
  if (Object.keys(value).sort().join(",") !== "E,Epok,K,index,pok") return false;
  if (
    !Number.isSafeInteger(value.index) ||
    (value.index as number) < 1 ||
    (value.index as number) > manifest.trustees.n ||
    typeof value.E !== "string" ||
    !Array.isArray(value.K) ||
    value.K.length !== manifest.trustees.k ||
    !Array.isArray(value.pok) ||
    value.pok.length !== manifest.trustees.k
  ) {
    return false;
  }
  const validProof = (proof: unknown): proof is CompactProof => {
    if (proof === null || typeof proof !== "object" || Array.isArray(proof)) return false;
    const item = proof as Record<string, unknown>;
    return (
      Object.keys(item).sort().join(",") === "c,u" &&
      typeof item.c === "string" &&
      typeof item.u === "string"
    );
  };
  return (
    validProof(value.Epok) &&
    value.K.every((point) => typeof point === "string") &&
    value.pok.every(validProof)
  );
}

export function verifyTrusteeCommit(
  manifest: BallotManifest,
  commit: unknown
): commit is TrusteeCommit {
  if (!validateCommitShape(commit, manifest)) return false;
  try {
    const digest = manifestHash(manifest);
    const E = decodeElementHex(commit.E, true);
    if (!verifyKnowledgeProof(digest, commit.index, 255, E, commit.Epok)) return false;
    for (let j = 0; j < commit.K.length; j += 1) {
      const K = decodeElementHex(commit.K[j], true);
      if (!verifyKnowledgeProof(digest, commit.index, j, K, commit.pok[j] as CompactProof)) {
        return false;
      }
    }
    return true;
  } catch {
    return false;
  }
}

export function createTrusteeShares(
  secrets: TrusteeSecrets,
  commits: readonly TrusteeCommit[],
  manifest: BallotManifest,
  rng: RandomBytes
): Promise<TrusteeShares> {
  const targets = [...commits].sort((left, right) => left.index - right.index);
  if (targets.length !== manifest.trustees.n) throw new TypeError("Missing trustee commitments");
  if (targets.some((commit, index) => commit.index !== index + 1)) {
    throw new TypeError("Trustee commitments must cover every index");
  }
  const digest = manifestHash(manifest);
  return (async () => {
    const shares: TrusteeShareCiphertext[] = [];
    for (const target of targets) {
      if (target.index === secrets.index) continue;
      const r = randomNonzeroScalar(rng);
      const R = multiplyBase(r);
      const E = decodeElementHex(target.E, true);
      const Z = multiply(E, r);
      const keyMaterial = sha512(
        H(TAGS.shareEnc, [
          { type: "bytes", value: digest },
          { type: "uint", value: secrets.index },
          { type: "uint", value: target.index },
          { type: "element", value: R },
          { type: "element", value: Z }
        ])
      ).slice(0, 32);
      const plaintext = bigIntToBytesLE(evaluatePolynomial(secrets.coefficients, target.index));
      const aad = concat(digest, u32be(secrets.index), u32be(target.index));
      const key = await crypto.subtle.importKey("raw", arrayBuffer(keyMaterial), "AES-GCM", false, [
        "encrypt"
      ]);
      const ciphertext = new Uint8Array(
        await crypto.subtle.encrypt(
          {
            name: "AES-GCM",
            iv: arrayBuffer(new Uint8Array(12)),
            additionalData: arrayBuffer(aad)
          },
          key,
          arrayBuffer(plaintext)
        )
      );
      shares.push({ to: target.index, R: encodeElementHex(R), ct: encodeBase64(ciphertext) });
    }
    return { index: secrets.index, shares };
  })();
}

function evaluatePolynomial(coefficients: readonly bigint[], index: number): bigint {
  let total = 0n;
  let power = 1n;
  for (const coefficient of coefficients) {
    total = scalarAdd(total, scalarMul(coefficient, power));
    power = scalarMul(power, BigInt(index));
  }
  return total;
}

export async function decryptAndVerifyShare(
  recipientIndex: number,
  recipientSecret: bigint,
  senderCommit: TrusteeCommit,
  share: TrusteeShareCiphertext,
  manifest: BallotManifest
): Promise<bigint> {
  if (share.to !== recipientIndex || senderCommit.index === recipientIndex) {
    throw new TypeError("Share is addressed to the wrong trustee");
  }
  const digest = manifestHash(manifest);
  const R = decodeElementHex(share.R, true);
  const Z = multiply(R, recipientSecret);
  const keyMaterial = sha512(
    H(TAGS.shareEnc, [
      { type: "bytes", value: digest },
      { type: "uint", value: senderCommit.index },
      { type: "uint", value: recipientIndex },
      { type: "element", value: R },
      { type: "element", value: Z }
    ])
  ).slice(0, 32);
  const aad = concat(digest, u32be(senderCommit.index), u32be(recipientIndex));
  const key = await crypto.subtle.importKey("raw", arrayBuffer(keyMaterial), "AES-GCM", false, [
    "decrypt"
  ]);
  const plaintext = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: arrayBuffer(new Uint8Array(12)), additionalData: arrayBuffer(aad) },
      key,
      arrayBuffer(decodeBase64(share.ct))
    )
  );
  const scalar = bytesToBigIntLE(plaintext);
  if (plaintext.length !== 32 || scalar >= SCALAR_ORDER)
    throw new TypeError("Invalid encrypted share");
  const expected = evaluateCommitment(senderCommit, recipientIndex);
  if (!equal(multiplyBase(scalar), expected))
    throw new TypeError("DKG share does not match commitments");
  return scalar;
}

export function evaluateCommitment(commit: TrusteeCommit, index: number): Element {
  let total = multiplyBase(0n);
  let power = 1n;
  for (const encoded of commit.K) {
    total = add(total, multiply(decodeElementHex(encoded), power));
    power = scalarMul(power, BigInt(index));
  }
  return total;
}

export function jointElectionKey(commits: readonly TrusteeCommit[]): Element {
  return sumPoints(commits.map((commit) => decodeElementHex(commit.K[0], true)));
}

export function trusteeVerificationKey(commits: readonly TrusteeCommit[], index: number): Element {
  return sumPoints(commits.map((commit) => evaluateCommitment(commit, index)));
}

export function aggregateSecretShare(shares: readonly bigint[]): bigint {
  return shares.reduce((total, share) => scalarAdd(total, share), 0n);
}

export function polynomialValue(secrets: TrusteeSecrets, index: number): bigint {
  return evaluatePolynomial(secrets.coefficients, index);
}

export function scalarBytes(value: bigint): Uint8Array {
  return encodeScalar(value);
}
