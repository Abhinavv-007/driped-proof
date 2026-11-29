import { beforeAll, describe, expect, it } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  aggregateLastBallots,
  createBallot,
  createBallotWithReveal,
  decryptAndVerifyShare,
  decryptBackup,
  discreteLogBounded,
  encryptBackup,
  jointElectionKey,
  recoverOptionTally,
  verifyBallot,
  verifyBallotReveal,
  verifyClosedElectionPrefix,
  verifyElectionBundle,
  verifyResultTotals,
  verifyTrusteeCommit,
  ballotTracker,
  ballotTrackerDigest,
  type Ballot,
  type ElectionBundle,
  type ElectionBundleEntry,
  type EncryptedBackup
} from "../src/index.js";
import {
  decodeBase64,
  decodeEntry,
  encodeBase64,
  encodeHex,
  formatCheckpoint,
  jcsBytes,
  rootFromLeaves,
  signNote
} from "@driped/proof";
import {
  add,
  bigIntToBytesLE,
  decodeElementHex,
  decodeScalarHex,
  encodeElementHex,
  encodeScalarHex,
  multiplyBase,
  SCALAR_ORDER
} from "../src/group.js";
import { manifestHash } from "../src/manifest.js";
import type { BallotManifest } from "../src/manifest.js";
import { verifyPartialDecryption } from "../src/tally.js";
import { trusteeVerificationKey } from "../src/dkg.js";
import { deterministicRandom, makeElectionFixture } from "./fixture.js";

function signBallot(ballot: Ballot, seed: Uint8Array, manifest: BallotManifest): Ballot {
  const unsigned = {
    v: ballot.v,
    election: ballot.election,
    credential: ballot.credential,
    prev: ballot.prev,
    answers: ballot.answers
  };
  const prefix = new TextEncoder().encode("glass-ballot/v1/ballot\n");
  const digest = manifestHash(manifest);
  const ballotDigest = sha256(jcsBytes(unsigned));
  const message = new Uint8Array(prefix.length + digest.length + ballotDigest.length);
  message.set(prefix);
  message.set(digest, prefix.length);
  message.set(ballotDigest, prefix.length + digest.length);
  return { ...unsigned, sig: encodeHex(ed25519.sign(message, seed)) };
}

function nextScalar(encoded: string): string {
  return encodeScalarHex((decodeScalarHex(encoded) + 1n) % SCALAR_ORDER);
}

function signedPrefix(bundle: ElectionBundle, entries: ElectionBundleEntry[]): ElectionBundle {
  const seed = new Uint8Array(32).fill(9);
  const checkpoint = signNote(
    formatCheckpoint({
      origin: bundle.origin,
      size: BigInt(entries.length),
      root: rootFromLeaves(entries.map((item) => decodeBase64(item.entry))),
      extensions: []
    }),
    "log.example",
    seed
  );
  return { ...bundle, checkpoint, entries };
}

async function encryptBackupFixture(
  value: unknown,
  version: EncryptedBackup["v"],
  passphrase: string
): Promise<EncryptedBackup> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const arrayBuffer = (bytes: Uint8Array): ArrayBuffer => Uint8Array.from(bytes).buffer;
  const material = await crypto.subtle.importKey(
    "raw",
    arrayBuffer(new TextEncoder().encode(passphrase)),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  const key = await crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: arrayBuffer(salt), iterations: 600_000 },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"]
  );
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: arrayBuffer(nonce) },
      key,
      arrayBuffer(jcsBytes(value))
    )
  );
  return {
    v: version,
    salt: encodeBase64(salt),
    nonce: encodeBase64(nonce),
    ciphertext: encodeBase64(ciphertext)
  };
}

describe("Glass Ballot v1", () => {
  let fixture: Awaited<ReturnType<typeof makeElectionFixture>>;

  beforeAll(async () => {
    fixture = await makeElectionFixture(25);
  });

  it("verifies the complete n=3, k=2 election with 25 voters, three questions, and revotes", () => {
    const result = verifyElectionBundle(fixture.bundle, fixture.opts);
    expect(result).toEqual({ ok: true, errors: [], totals: fixture.totals });
    expect(result.totals?.mayor.alice).toBeDefined();
    expect(fixture.ballots.length).toBe(30);
  });

  it("verifies a closed untallied prefix and recomputes its aggregate", () => {
    const closeIndex = fixture.bundle.entries.findIndex(
      (entry) => decodeEntry(decodeBase64(entry.entry)).kind === "ballot.close"
    );
    const prefix = signedPrefix(fixture.bundle, fixture.bundle.entries.slice(0, closeIndex + 1));
    const full = verifyElectionBundle(fixture.bundle, fixture.opts);
    const verified = verifyClosedElectionPrefix(prefix, fixture.opts);

    expect(full.ok).toBe(true);
    expect(verified.ok).toBe(true);
    if (!verified.ok) throw new Error("Closed election prefix did not verify");
    expect(verified.manifest).toEqual(fixture.manifest);
    expect(verified.commits).toEqual(fixture.commits);
    expect(verified.aggregate).toEqual(aggregateLastBallots(fixture.manifest, fixture.ballots));
  });

  it("rejects open, tampered, and untrusted election prefixes", () => {
    const closeIndex = fixture.bundle.entries.findIndex(
      (entry) => decodeEntry(decodeBase64(entry.entry)).kind === "ballot.close"
    );
    const openBundle = signedPrefix(fixture.bundle, fixture.bundle.entries.slice(0, closeIndex));
    expect(verifyClosedElectionPrefix(openBundle, fixture.opts)).toMatchObject({
      ok: false,
      errors: ["EVENT_ORDER"]
    });

    const closedBundle = signedPrefix(
      fixture.bundle,
      fixture.bundle.entries.slice(0, closeIndex + 1)
    );
    const tampered = structuredClone(closedBundle);
    const cast = tampered.entries.find(
      (entry) => decodeEntry(decodeBase64(entry.entry)).kind === "ballot.cast"
    );
    if (cast === undefined || typeof cast.body !== "object" || cast.body === null) {
      throw new Error("Missing cast body");
    }
    cast.body = { ...cast.body, sig: "00".repeat(64) };
    expect(verifyClosedElectionPrefix(tampered, fixture.opts)).toMatchObject({
      ok: false,
      errors: ["BODY_COMMITMENT"]
    });
    expect(
      verifyClosedElectionPrefix(closedBundle, { ...fixture.opts, logKey: "wrong-key" })
    ).toMatchObject({ ok: false, errors: ["CHECKPOINT_UNTRUSTED"] });
  });

  it("accepts a full tallied bundle in closed-prefix mode", () => {
    expect(verifyClosedElectionPrefix(fixture.bundle, fixture.opts)).toMatchObject({
      ok: true,
      manifest: fixture.manifest,
      commits: fixture.commits
    });
  });

  it("returns a verifiable Benaloh reveal from the worker-safe ballot API", () => {
    const credential = fixture.credentials[0];
    if (credential === undefined) throw new Error("Missing credential");
    const selection = Object.fromEntries(
      fixture.manifest.questions.map((question) => [
        question.id,
        question.options.slice(0, question.min).map((option) => option.id)
      ])
    );
    const created = createBallotWithReveal(
      fixture.manifest,
      jointElectionKey(fixture.commits),
      credential.seed,
      selection,
      deterministicRandom("ballot-reveal-test")
    );
    expect(
      verifyBallotReveal(
        fixture.manifest,
        jointElectionKey(fixture.commits),
        created.ballot,
        created.reveal
      )
    ).toBe(true);
  });

  it("rejects mutated range proofs and signatures", () => {
    const ballot = JSON.parse(JSON.stringify(fixture.ballots.at(-1))) as Ballot;
    const credentialSet = new Set(fixture.ballots.map((item) => item.credential));
    const original = ballot.answers[0]?.choices[0]?.proof[0]?.c;
    if (original === undefined) throw new Error("Missing range proof");
    const incremented =
      (decodeScalarHex(original) + 1n) % (2n ** 252n + 27742317777372353535851937790883648493n);
    ballot.answers[0]!.choices[0]!.proof[0]!.c = encodeScalarHex(incremented);
    expect(
      verifyBallot(fixture.manifest, jointElectionKey(fixture.commits), ballot, credentialSet)
    ).toBe(false);
    const signed = JSON.parse(JSON.stringify(fixture.ballots.at(-1))) as Ballot;
    signed.sig = `${signed.sig[0] === "0" ? "1" : "0"}${signed.sig.slice(1)}`;
    expect(
      verifyBallot(fixture.manifest, jointElectionKey(fixture.commits), signed, credentialSet)
    ).toBe(false);
  });

  it("rejects flipped c/u values in ballot, DKG, and decryption proofs", () => {
    const ballot = structuredClone(fixture.ballots.at(-1)!);
    const credential = fixture.credentials.find(
      (item) => encodeHex(item.publicKey) === ballot.credential
    );
    if (credential === undefined) throw new Error("Missing ballot credential");
    const credentials = new Set(fixture.credentials.map((item) => encodeHex(item.publicKey)));
    const proofTargets = [
      (value: Ballot) => value.answers[0]!.choices[0]!.proof[0]!,
      (value: Ballot) => value.answers[0]!.sumProof[0]!
    ];
    for (const getProof of proofTargets) {
      for (const field of ["c", "u"] as const) {
        const changed = structuredClone(ballot);
        const proof = getProof(changed);
        proof[field] = nextScalar(proof[field]);
        expect(
          verifyBallot(
            fixture.manifest,
            jointElectionKey(fixture.commits),
            signBallot(changed, credential.seed, fixture.manifest),
            credentials
          )
        ).toBe(false);
      }
    }

    const commit = fixture.commits[0];
    if (commit === undefined) throw new Error("Missing trustee commitment");
    const commitProofs = [commit.Epok, ...commit.pok];
    for (let index = 0; index < commitProofs.length; index += 1) {
      for (const field of ["c", "u"] as const) {
        const changed = structuredClone(commit);
        const proof = index === 0 ? changed.Epok : changed.pok[index - 1];
        if (proof === undefined) throw new Error("Missing trustee proof");
        proof[field] = nextScalar(proof[field]);
        expect(verifyTrusteeCommit(fixture.manifest, changed)).toBe(false);
      }
    }

    const partialBody = fixture.partialBodies.get(1);
    const question = fixture.manifest.questions[0];
    const option = question?.options[0];
    const aggregate =
      question === undefined || option === undefined
        ? undefined
        : fixture.aggregate.values.get(question.id)?.get(option.id);
    const partial = partialBody?.decryptions[0];
    if (
      question === undefined ||
      option === undefined ||
      aggregate === undefined ||
      partial === undefined
    ) {
      throw new Error("Missing partial decryption fixture");
    }
    for (const field of ["c", "u"] as const) {
      const changed = structuredClone(partial);
      changed.proof[field] = nextScalar(changed.proof[field]);
      expect(
        verifyPartialDecryption(
          manifestHash(fixture.manifest),
          jointElectionKey(fixture.commits),
          1,
          trusteeVerificationKey(fixture.commits, 1),
          question.id,
          option.id,
          aggregate.A,
          changed
        )
      ).toBeNull();
    }
  });

  it("rejects wrong keys, manifests, credentials, and an option encrypted as two", () => {
    const ballot = fixture.ballots.at(-1);
    if (ballot === undefined) throw new Error("Missing ballot fixture");
    const credential = fixture.credentials.find(
      (item) => encodeHex(item.publicKey) === ballot.credential
    );
    if (credential === undefined) throw new Error("Missing ballot credential");
    const credentials = new Set(fixture.credentials.map((item) => encodeHex(item.publicKey)));
    const publicKey = jointElectionKey(fixture.commits);
    expect(verifyBallot(fixture.manifest, multiplyBase(123456789n), ballot, credentials)).toBe(
      false
    );

    const changedManifest = structuredClone(fixture.manifest);
    changedManifest.title += " changed";
    expect(
      verifyBallot(
        changedManifest,
        publicKey,
        signBallot(ballot, credential.seed, changedManifest),
        credentials
      )
    ).toBe(false);

    const otherCredential = fixture.credentials.find(
      (item) => encodeHex(item.publicKey) !== ballot.credential
    );
    if (otherCredential === undefined) throw new Error("Missing second credential");
    const wrongCredential = {
      ...structuredClone(ballot),
      credential: encodeHex(otherCredential.publicKey)
    };
    expect(
      verifyBallot(
        fixture.manifest,
        publicKey,
        signBallot(wrongCredential, otherCredential.seed, fixture.manifest),
        credentials
      )
    ).toBe(false);

    const twoVoteBallot = structuredClone(ballot);
    const measure = twoVoteBallot.answers.find((answer) => answer.q === "measure");
    if (measure === undefined || measure.choices[0] === undefined) {
      throw new Error("Missing measure ballot");
    }
    const selectedChoice = measure.choices[0];
    selectedChoice.beta = encodeElementHex(
      add(decodeElementHex(selectedChoice.beta), multiplyBase(1n))
    );
    expect(
      verifyBallot(
        fixture.manifest,
        publicKey,
        signBallot(twoVoteBallot, credential.seed, fixture.manifest),
        credentials
      )
    ).toBe(false);
  });

  it("rejects selections whose question sum is outside the manifest bounds", () => {
    const credential = fixture.credentials[0];
    if (credential === undefined) throw new Error("Missing ballot credential");
    const rng = (length: number): Uint8Array => new Uint8Array(length).fill(7);
    const publicKey = jointElectionKey(fixture.commits);
    expect(() =>
      createBallot(
        fixture.manifest,
        publicKey,
        credential.seed,
        {
          mayor: ["alice", "bob", "carol"],
          council: ["north"],
          measure: ["yes", "no"]
        },
        rng
      )
    ).toThrow(RangeError);
    expect(() =>
      createBallot(
        fixture.manifest,
        publicKey,
        credential.seed,
        { mayor: ["alice"], council: ["north"], measure: [] },
        rng
      )
    ).toThrow(RangeError);
  });

  it("rejects bad DKG proofs and encrypted shares", async () => {
    const badCommit = structuredClone(fixture.commits[0]);
    if (badCommit === undefined) throw new Error("Missing trustee commit");
    badCommit.Epok.c = `${badCommit.Epok.c[0] === "0" ? "1" : "0"}${badCommit.Epok.c.slice(1)}`;
    expect(verifyTrusteeCommit(fixture.manifest, badCommit)).toBe(false);

    const encrypted = structuredClone(fixture.shares[0]?.shares[0]);
    if (encrypted === undefined) throw new Error("Missing encrypted share");
    const badLast = encrypted.ct.at(-1) === "A" ? "B" : "A";
    encrypted.ct = `${encrypted.ct.slice(0, -1)}${badLast}`;
    await expect(
      decryptAndVerifyShare(
        encrypted.to,
        fixture.secrets[encrypted.to - 1]?.e ?? 0n,
        fixture.commits[0]!,
        encrypted,
        fixture.manifest
      )
    ).rejects.toThrow();
  });

  it("recovers the same totals from every 2-of-3 subset and rejects a 1-of-3 result", () => {
    const subsets = [
      [1, 2],
      [1, 3],
      [2, 3]
    ];
    for (const question of fixture.manifest.questions) {
      for (const option of question.options) {
        const item = fixture.aggregate.values.get(question.id)?.get(option.id);
        if (item === undefined) throw new Error("Missing aggregate");
        const partials = new Map<number, ReturnType<typeof decodeElementHex>>();
        for (const index of [1, 2, 3]) {
          const partial = fixture.partialBodies
            .get(index)
            ?.decryptions.find(
              (candidate) => candidate.q === question.id && candidate.o === option.id
            );
          if (partial === undefined) throw new Error("Missing partial decryption");
          partials.set(index, decodeElementHex(partial.D));
        }
        for (const subset of subsets) {
          expect(recoverOptionTally(item.B, partials, subset, 25)).toBe(
            fixture.totals[question.id]?.[option.id]
          );
        }
        expect(recoverOptionTally(item.B, partials, [1], 25)).toBeNull();
      }
    }
    const result = verifyResultTotals(fixture.aggregate, fixture.manifest, new Map(), {
      counted: 25,
      totals: fixture.totals,
      trustees: [1]
    });
    expect(result).toBeNull();
  });

  it("bounds discrete logs and emits a grouped tracker", () => {
    expect(discreteLogBounded(multiplyBase(17n), 17)).toBe(17);
    expect(discreteLogBounded(multiplyBase(17n), 16)).toBeNull();
    const tracker = ballotTracker(fixture.ballots.at(-1)!);
    expect(tracker).toMatch(/^[A-Z2-7]{4}(?: [A-Z2-7]{4}){12}$/);
    expect(ballotTrackerDigest(fixture.ballots.at(-1)!)).toMatch(/^[0-9a-f]{64}$/);
  });

  it("round-trips trustee backups and rejects a wrong passphrase", async () => {
    const value = {
      e_i: "01",
      a_i: ["02", "03"],
      s_i: "04",
      context: {
        electionId: "garden-vote-2026",
        manifestDigest: "ab".repeat(32),
        trusteeIndex: 1
      }
    };
    const encrypted = await encryptBackup(value, "test passphrase");
    expect(encrypted.v).toBe(2);
    await expect(decryptBackup(encrypted, "test passphrase")).resolves.toEqual(value);
    await expect(decryptBackup(encrypted, "wrong passphrase")).rejects.toThrow();
  });

  it("accepts legacy v1 backups as unbound", async () => {
    const legacy = { e_i: "01", a_i: ["02", "03"], s_i: "04" };
    const encrypted = await encryptBackupFixture(legacy, 1, "test passphrase");

    await expect(decryptBackup(encrypted, "test passphrase")).resolves.toEqual({
      ...legacy,
      context: undefined
    });
  });

  it("rejects unbound v2 backups and v1/v2 version confusion", async () => {
    const legacy = { e_i: "01", a_i: ["02", "03"], s_i: "04" };
    const legacyEnvelope = await encryptBackupFixture(legacy, 1, "test passphrase");
    const unboundV2 = await encryptBackupFixture(legacy, 2, "test passphrase");
    const boundV2 = await encryptBackup(
      {
        ...legacy,
        context: {
          electionId: "garden-vote-2026",
          manifestDigest: "ab".repeat(32),
          trusteeIndex: 1
        }
      },
      "test passphrase"
    );

    await expect(decryptBackup(unboundV2, "test passphrase")).rejects.toThrow(
      "Invalid trustee backup plaintext"
    );
    await expect(decryptBackup({ ...legacyEnvelope, v: 2 }, "test passphrase")).rejects.toThrow(
      "Invalid trustee backup plaintext"
    );
    await expect(decryptBackup({ ...boundV2, v: 1 }, "test passphrase")).rejects.toThrow(
      "Invalid trustee backup plaintext"
    );
  });

  it("emits canonical group and scalar strings", () => {
    expect(encodeElementHex(decodeElementHex(fixture.commits[0]!.E))).toMatch(/^[0-9a-f]{64}$/);
    expect(encodeScalarHex(decodeScalarHex("00".repeat(32)))).toBe("00".repeat(32));
    expect(encodeHex(new Uint8Array(32))).toBe("00".repeat(32));
  });

  it("rejects non-canonical elements, identity public keys, and out-of-range scalars", () => {
    expect(() => decodeElementHex("ff".repeat(32))).toThrow();
    expect(() => decodeElementHex("00".repeat(32), true)).toThrow();
    expect(() => decodeElementHex(`${"00".repeat(32)}\n`)).toThrow();
    expect(() => decodeScalarHex(encodeHex(bigIntToBytesLE(SCALAR_ORDER)))).toThrow();
    expect(() => decodeScalarHex("AA".repeat(32))).toThrow();
    expect(() => decodeScalarHex(`${"00".repeat(32)}\n`)).toThrow();
  });
});
