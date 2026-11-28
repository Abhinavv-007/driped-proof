import {
  aggregateLastBallots,
  ballotTrackerDigest,
  createBallot,
  createCredential,
  createPartialDecryptionBody,
  createTrustee,
  createTrusteeShares,
  decryptAndVerifyShare,
  jointElectionKey,
  manifestHash,
  polynomialValue,
  trusteeVerificationKey,
  type Aggregate,
  type Ballot,
  type BallotManifest,
  type TrusteeCommit,
  type TrusteeSecrets
} from "../src/index.js";
import {
  encodeBase64,
  decodeBase64,
  encodeEntry,
  encodeHex,
  formatCheckpoint,
  jcsBytes,
  rootFromLeaves,
  signNote,
  verifierKeyForSeed
} from "@driped/proof";
import { sha256 } from "@noble/hashes/sha2.js";

function concatenate(...parts: Uint8Array[]): Uint8Array {
  const output = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

export function deterministicRandom(label: string): (length: number) => Uint8Array {
  const seed = new TextEncoder().encode(label);
  let counter = 0;
  return (length) => {
    const output = new Uint8Array(length);
    let offset = 0;
    while (offset < length) {
      const count = new Uint8Array(4);
      new DataView(count.buffer).setUint32(0, counter++);
      const block = sha256(concatenate(seed, count));
      output.set(block.subarray(0, Math.min(block.length, length - offset)), offset);
      offset += Math.min(block.length, length - offset);
    }
    return output;
  };
}

export function fixtureManifest(voters = 25): BallotManifest {
  return {
    v: 1,
    id: "election-2026",
    title: "General election",
    org: "Example",
    questions: [
      {
        id: "mayor",
        title: "Mayor",
        min: 0,
        max: 2,
        options: [
          { id: "alice", label: "Alice" },
          { id: "bob", label: "Bob" },
          { id: "carol", label: "Carol" }
        ]
      },
      {
        id: "council",
        title: "Council",
        min: 1,
        max: 3,
        options: [
          { id: "north", label: "North" },
          { id: "south", label: "South" },
          { id: "east", label: "East" },
          { id: "west", label: "West" }
        ]
      },
      {
        id: "measure",
        title: "Measure",
        min: 2,
        max: 3,
        options: [
          { id: "yes", label: "Yes" },
          { id: "no", label: "No" },
          { id: "abstain", label: "Abstain" }
        ]
      }
    ],
    opens: 100,
    closes: 200,
    trustees: { n: 3, k: 2 },
    trusteeNames: ["trustee-1", "trustee-2", "trustee-3"],
    voters,
    clientBundleHash: "ab".repeat(32)
  };
}

export function bodyBoundManifest(
  optionCounts: readonly number[],
  shortIds = false
): BallotManifest {
  const manifest = fixtureManifest(1);
  manifest.id = shortIds ? "election1" : "a".repeat(63);
  manifest.questions = optionCounts.map((optionCount, questionIndex) => ({
    id: shortIds ? `q${questionIndex}` : `q${String(questionIndex).padStart(31, "0")}`,
    title: `Question ${questionIndex}`,
    min: 0,
    max: 1,
    options: Array.from({ length: optionCount }, (_, optionIndex) => ({
      id: shortIds
        ? `o${questionIndex}-${optionIndex}`
        : `o${String(questionIndex).padStart(10, "0")}${String(optionIndex).padStart(21, "0")}`,
      label: `Option ${optionIndex}`
    }))
  }));
  return manifest;
}

function selectionFor(
  voter: number,
  manifest: BallotManifest,
  alternate = false
): Record<string, string[]> {
  const offset = alternate ? 1 : 0;
  const selection = Object.create(null) as Record<string, string[]>;
  for (const question of manifest.questions) {
    if (question.id === "mayor") {
      selection[question.id] =
        voter % 4 === 0 ? [] : [["alice", "bob", "carol"][(voter + offset) % 3] ?? "alice"];
    } else if (question.id === "council") {
      selection[question.id] = [
        ["north", "south", "east", "west"][(voter + offset) % 4] ?? "north",
        ["north", "south", "east", "west"][(voter + offset + 1) % 4] ?? "south"
      ];
    } else if (question.id === "measure") {
      selection[question.id] = ["yes", "no"];
    } else {
      selection[question.id] = question.options
        .slice(0, Math.max(question.min, Math.min(question.max, 1)))
        .map((option) => option.id);
    }
  }
  return selection;
}

export interface ElectionFixture {
  manifest: BallotManifest;
  bundle: {
    v: 1;
    origin: string;
    checkpoint: string;
    entries: Array<{ index: number; entry: string; body: unknown }>;
  };
  opts: { logKey: string; now: number };
  commits: TrusteeCommit[];
  secrets: TrusteeSecrets[];
  credentials: ReturnType<typeof createCredential>[];
  secretShares: Map<number, bigint>;
  aggregate: Aggregate;
  partialBodies: Map<number, ReturnType<typeof createPartialDecryptionBody>>;
  shares: Awaited<ReturnType<typeof createTrusteeShares>>[];
  ballots: Ballot[];
  totals: Record<string, Record<string, number>>;
}

export async function makeElectionFixture(
  voters = 25,
  manifestOverride?: BallotManifest
): Promise<ElectionFixture> {
  const manifest = manifestOverride ?? fixtureManifest(voters);
  const rng = deterministicRandom(`ballot-fixture-${voters}`);
  const trusteePairs = [1, 2, 3].map((index) => createTrustee(index, manifest, rng));
  const secrets = trusteePairs.map((pair) => pair.secrets);
  const commits = trusteePairs.map((pair) => pair.commit);
  const digest = manifestHash(manifest);

  const shares = await Promise.all(
    secrets.map((secret) =>
      createTrusteeShares(secret, commits, manifest, deterministicRandom(`shares-${secret.index}`))
    )
  );
  const secretShares = new Map<number, bigint>();
  for (let recipient = 1; recipient <= 3; recipient += 1) {
    const values = [polynomialValue(secrets[recipient - 1] as TrusteeSecrets, recipient)];
    for (let senderIndex = 0; senderIndex < 3; senderIndex += 1) {
      const sender = secrets[senderIndex];
      if (sender === undefined || sender.index === recipient) continue;
      const ciphertext = shares[senderIndex]?.shares.find((item) => item.to === recipient);
      const senderCommit = commits[senderIndex];
      if (ciphertext === undefined || senderCommit === undefined)
        throw new Error("Missing DKG share");
      values.push(
        await decryptAndVerifyShare(
          recipient,
          secrets[recipient - 1]?.e ?? 0n,
          senderCommit,
          ciphertext,
          manifest
        )
      );
    }
    secretShares.set(
      recipient,
      values.reduce(
        (total, value) => (total + value) % (2n ** 252n + 27742317777372353535851937790883648493n),
        0n
      )
    );
  }

  const credentials = Array.from({ length: voters }, (_, index) =>
    createCredential(deterministicRandom(`credential-${voters}-${index}`))
  ).sort((left, right) => {
    const a = encodeHex(left.publicKey);
    const b = encodeHex(right.publicKey);
    return a < b ? -1 : a > b ? 1 : 0;
  });
  const credentialKeys = credentials.map((credential) => encodeHex(credential.publicKey));
  const ballots: Ballot[] = [];
  const selectedByCredential = new Map<string, Record<string, string[]>>();
  for (let index = 0; index < credentials.length; index += 1) {
    const credential = credentials[index];
    if (credential === undefined) continue;
    let previousTracker = "";
    if (index < Math.min(5, voters)) {
      const alternate = selectionFor(index, manifest, true);
      const firstBallot = createBallot(
        manifest,
        jointElectionKey(commits),
        credential.seed,
        alternate,
        deterministicRandom(`revote-first-${index}`),
        previousTracker
      );
      ballots.push(firstBallot);
      previousTracker = ballotTrackerDigest(firstBallot);
    }
    const selection = selectionFor(index, manifest);
    const credentialHex = encodeHex(credential.publicKey);
    selectedByCredential.set(credentialHex, selection);
    const ballot = createBallot(
      manifest,
      jointElectionKey(commits),
      credential.seed,
      selection,
      deterministicRandom(`vote-${index}`),
      previousTracker
    );
    ballots.push(ballot);
  }

  const aggregate = aggregateLastBallots(manifest, ballots);
  const totals = new Map<string, Map<string, number>>();
  for (const question of manifest.questions) {
    const row = new Map<string, number>();
    for (const option of question.options) {
      let count = 0;
      for (const selection of selectedByCredential.values()) {
        if (selection[question.id]?.includes(option.id)) count += 1;
      }
      row.set(option.id, count);
    }
    totals.set(question.id, row);
  }
  const outputTotals = Object.fromEntries(
    [...totals].map(([questionId, row]) => [questionId, Object.fromEntries(row)])
  );

  const events: Array<{ kind: string; body: unknown; t: number }> = [
    { kind: "ballot.manifest", body: manifest, t: 100 },
    ...commits.map((body) => ({ kind: "ballot.trustee-commit", body, t: 105 })),
    ...shares.map((body) => ({ kind: "ballot.trustee-shares", body, t: 110 })),
    {
      kind: "ballot.credentials",
      body: { chunk: 0, of: 1, keys: credentialKeys },
      t: 115
    },
    { kind: "ballot.open", body: { election: manifest.id }, t: 120 },
    ...ballots.map((body, index) => ({ kind: "ballot.cast", body, t: index < 5 ? 150 : 160 })),
    { kind: "ballot.close", body: { election: manifest.id }, t: 200 }
  ];
  const partialBodies = new Map<number, ReturnType<typeof createPartialDecryptionBody>>();
  for (const index of [1, 2, 3]) {
    const secret = secretShares.get(index);
    if (secret === undefined) throw new Error("Missing aggregated trustee share");
    const body = createPartialDecryptionBody(
      digest,
      jointElectionKey(commits),
      index,
      secret,
      trusteeVerificationKey(commits, index),
      manifest,
      aggregate,
      deterministicRandom(`partial-${index}`)
    );
    partialBodies.set(index, body);
    events.push({
      kind: "ballot.partial-decrypt",
      body,
      t: 210 + index
    });
  }
  events.push({
    kind: "ballot.result",
    body: { counted: voters, totals: outputTotals, trustees: [1, 2] },
    t: 220
  });

  const entries = events.map((event, index) => {
    const commitment = encodeHex(sha256(jcsBytes(event.body)));
    const bytes = encodeEntry({ v: 1, kind: event.kind, t: event.t, c: commitment });
    return { index, entry: encodeBase64(bytes), body: event.body };
  });
  const root = rootFromLeaves(entries.map((entry) => decodeBase64(entry.entry)));
  const origin = "proof.driped.in/ballot/election-2026";
  const logSeed = new Uint8Array(32).fill(9);
  const checkpoint = signNote(
    formatCheckpoint({ origin, size: BigInt(entries.length), root, extensions: [] }),
    "log.example",
    logSeed
  );
  return {
    manifest,
    bundle: { v: 1, origin, checkpoint, entries },
    opts: { logKey: verifierKeyForSeed("log.example", logSeed), now: 1_800_000_000 },
    commits,
    secrets,
    credentials,
    secretShares,
    aggregate,
    partialBodies,
    shares,
    ballots,
    totals: outputTotals
  };
}
