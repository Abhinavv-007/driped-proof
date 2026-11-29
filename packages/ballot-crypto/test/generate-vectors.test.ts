import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import {
  decodeBase64,
  decodeEntry,
  encodeBase64,
  encodeEntry,
  encodeHex,
  formatCheckpoint,
  jcsBytes,
  parseCheckpoint,
  rootFromLeaves,
  signNote
} from "@driped/proof";
import { writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { format, resolveConfig } from "prettier";
import { it } from "vitest";
import {
  aggregateLastBallots,
  ballotTrackerDigest,
  createBallot,
  createCredential,
  createPartialDecryptionBody,
  createTrusteeCommit,
  jointElectionKey,
  manifestHash,
  trusteeVerificationKey,
  type Ballot,
  type BallotManifest
} from "../src/index.js";
import {
  SCALAR_ORDER,
  decodeScalarHex,
  encodeElementHex,
  encodeScalarHex,
  multiplyBase,
  reduceWide
} from "../src/group.js";
import type { ElectionBundle } from "../src/verify.js";
import {
  deterministicRandom,
  bodyBoundManifest,
  fixtureManifest,
  makeElectionFixture,
  type ElectionFixture
} from "./fixture.js";

const generate = process.env.GENERATE_BALLOT_VECTORS === "1" ? it : it.skip;

interface VectorEvent {
  kind: string;
  t: number;
  body: unknown;
}

interface Mutation {
  name: string;
  bundle: ElectionBundle;
  expected: string;
}

function eventsFrom(bundle: ElectionBundle): VectorEvent[] {
  return bundle.entries.map((entry) => {
    const decoded = decodeEntry(decodeBase64(entry.entry));
    return { kind: decoded.kind, t: decoded.t, body: structuredClone(entry.body) };
  });
}

function flipScalar(value: string): string {
  return encodeScalarHex(decodeScalarHex(value) === 0n ? 1n : 0n);
}

function flipLastHex(value: string): string {
  const last = Number.parseInt(value.at(-1) ?? "0", 16);
  return `${value.slice(0, -1)}${(last ^ 1).toString(16)}`;
}

function signBallot(manifest: BallotManifest, ballot: Ballot, seed: Uint8Array): Ballot {
  const unsigned = {
    v: ballot.v,
    election: ballot.election,
    credential: ballot.credential,
    prev: ballot.prev,
    answers: ballot.answers
  };
  const prefix = new TextEncoder().encode("glass-ballot/v1/ballot\n");
  const digest = sha256(jcsBytes(manifest));
  const ballotDigest = sha256(jcsBytes(unsigned));
  const message = new Uint8Array(prefix.length + digest.length + ballotDigest.length);
  message.set(prefix);
  message.set(digest, prefix.length);
  message.set(ballotDigest, prefix.length + digest.length);
  return { ...unsigned, sig: encodeHex(ed25519.sign(message, seed)) };
}

function seedForCredential(fixture: ElectionFixture, credential: string): Uint8Array {
  const found = fixture.credentials.find((item) => encodeHex(item.publicKey) === credential);
  if (found === undefined) throw new Error("Missing credential seed");
  return found.seed;
}

generate("writes deterministic Glass Ballot cross-implementation vectors", async () => {
  const fixture = await makeElectionFixture(2);
  const logSeed = new Uint8Array(32).fill(9);
  const repack = (events: VectorEvent[], rootOverride?: Uint8Array): ElectionBundle => {
    const entries = events.map((event, index) => {
      const commitment = encodeHex(sha256(jcsBytes(event.body)));
      const bytes = encodeEntry({ v: 1, kind: event.kind, t: event.t, c: commitment });
      return { index, entry: encodeBase64(bytes), body: event.body };
    });
    const root = rootOverride ?? rootFromLeaves(entries.map((entry) => decodeBase64(entry.entry)));
    const checkpoint = signNote(
      formatCheckpoint({
        origin: fixture.bundle.origin,
        size: BigInt(entries.length),
        root,
        extensions: []
      }),
      "log.example",
      logSeed
    );
    return { ...fixture.bundle, checkpoint, entries };
  };

  const mutations: Mutation[] = [];
  const addMutation = (name: string, expected: string, mutate: (events: VectorEvent[]) => void) => {
    const events = eventsFrom(fixture.bundle);
    mutate(events);
    mutations.push({ name, bundle: repack(events), expected });
  };
  const firstEvent = (events: VectorEvent[], kind: string): VectorEvent => {
    const event = events.find((item) => item.kind === kind);
    if (event === undefined) throw new Error(`Missing ${kind} event`);
    return event;
  };
  const allEvents = (events: VectorEvent[], kind: string): VectorEvent[] =>
    events.filter((item) => item.kind === kind);
  const firstCast = (events: VectorEvent[]): VectorEvent => firstEvent(events, "ballot.cast");
  const resignCast = (event: VectorEvent, manifest: BallotManifest) => {
    const ballot = event.body as Ballot;
    event.body = signBallot(manifest, ballot, seedForCredential(fixture, ballot.credential));
  };

  const wrongIndex = structuredClone(fixture.bundle);
  wrongIndex.entries[1]!.index = 9;
  const invalidEntry = structuredClone(fixture.bundle);
  invalidEntry.entries[1]!.entry = "!";
  const badBody = structuredClone(fixture.bundle);
  (badBody.entries[0]!.body as Record<string, unknown>).title = "mutated";
  const wrongOrigin = structuredClone(fixture.bundle);
  wrongOrigin.origin = "proof.driped.in/ballot/other-election";
  const trailingNewlineOrigin = structuredClone(fixture.bundle);
  trailingNewlineOrigin.origin = `${trailingNewlineOrigin.origin}\n`;
  const wrongSize = structuredClone(fixture.bundle);
  wrongSize.entries.pop();
  const wrongRoot = parseCheckpoint(fixture.bundle.checkpoint).root.slice();
  wrongRoot[0] = (wrongRoot[0] ?? 0) ^ 1;
  const wrongRootBundle = repack(eventsFrom(fixture.bundle), wrongRoot);
  addMutation("event-order", "EVENT_ORDER", (events) => {
    const commit = events.findIndex((event) => event.kind === "ballot.trustee-commit");
    const shares = events.findIndex((event) => event.kind === "ballot.trustee-shares");
    [events[commit], events[shares]] = [events[shares]!, events[commit]!];
  });
  addMutation("degenerate-joint-key", "DKG_DEGENERATE_KEY", (events) => {
    const finalSecret = fixture.secrets.at(-1);
    const finalCommitEvent = allEvents(events, "ballot.trustee-commit").at(-1);
    if (finalSecret === undefined || finalCommitEvent === undefined) {
      throw new Error("Missing final trustee commitment");
    }
    const precedingSum =
      fixture.secrets
        .slice(0, -1)
        .reduce((sum, secret) => sum + (secret.coefficients[0] ?? 0n), 0n) % SCALAR_ORDER;
    const coefficients = [
      (SCALAR_ORDER - precedingSum) % SCALAR_ORDER,
      ...finalSecret.coefficients.slice(1)
    ];
    finalCommitEvent.body = createTrusteeCommit(
      { ...finalSecret, coefficients },
      fixture.manifest,
      deterministicRandom("degenerate-joint-key")
    );
  });
  mutations.unshift(
    { name: "wrong-index", bundle: wrongIndex, expected: "ENTRY_INDEX" },
    { name: "invalid-entry", bundle: invalidEntry, expected: "ENTRY_INVALID" },
    { name: "body-commitment", bundle: badBody, expected: "BODY_COMMITMENT" },
    { name: "checkpoint-origin", bundle: wrongOrigin, expected: "CHECKPOINT_ORIGIN" },
    {
      name: "origin-trailing-newline",
      bundle: trailingNewlineOrigin,
      expected: "BUNDLE_INVALID"
    },
    { name: "entry-count", bundle: wrongSize, expected: "ENTRY_COUNT" },
    { name: "root-mismatch", bundle: wrongRootBundle, expected: "ROOT_MISMATCH" }
  );

  addMutation("manifest-invalid-bounds", "MANIFEST_INVALID", (events) => {
    const manifest = events[0]!.body as BallotManifest;
    manifest.questions[0]!.min = manifest.questions[0]!.max + 1;
  });
  addMutation("manifest-body-limit", "MANIFEST_INVALID", (events) => {
    const manifest = bodyBoundManifest([50, 50, 32]);
    manifest.id = fixture.manifest.id;
    events[0]!.body = manifest;
  });
  addMutation("cast-extra-key", "BALLOT_INVALID", (events) => {
    (firstCast(events).body as Record<string, unknown>).unexpected = true;
  });
  addMutation("trustee-commit-flipped-k-pok-c", "CEREMONY_INVALID", (events) => {
    const commit = firstEvent(events, "ballot.trustee-commit").body as {
      pok: Array<{ c: string }>;
    };
    commit.pok[0]!.c = flipScalar(commit.pok[0]!.c);
  });
  addMutation("trustee-commit-flipped-e-pok-u", "CEREMONY_INVALID", (events) => {
    const commit = firstEvent(events, "ballot.trustee-commit").body as { Epok: { u: string } };
    commit.Epok.u = flipScalar(commit.Epok.u);
  });
  addMutation("duplicate-trustee-commit-index", "CEREMONY_INVALID", (events) => {
    const commits = allEvents(events, "ballot.trustee-commit");
    commits[1]!.body = structuredClone(commits[0]!.body);
  });
  addMutation("shares-before-all-commits", "EVENT_ORDER", (events) => {
    let lastCommit = -1;
    events.forEach((event, index) => {
      if (event.kind === "ballot.trustee-commit") lastCommit = index;
    });
    const firstShare = events.findIndex((event) => event.kind === "ballot.trustee-shares");
    const [share] = events.splice(firstShare, 1);
    events.splice(lastCommit, 0, share!);
  });
  addMutation("trustee-shares-n-minus-two", "CEREMONY_INVALID", (events) => {
    const body = firstEvent(events, "ballot.trustee-shares").body as { shares: unknown[] };
    body.shares = body.shares.slice(0, -1);
  });
  addMutation("trustee-shares-unsorted-targets", "CEREMONY_INVALID", (events) => {
    const body = firstEvent(events, "ballot.trustee-shares").body as { shares: unknown[] };
    body.shares.reverse();
  });
  addMutation("credentials-not-ascending", "CREDENTIALS_INVALID", (events) => {
    const body = firstEvent(events, "ballot.credentials").body as { keys: string[] };
    body.keys.reverse();
  });
  addMutation("credential-total-not-voters", "CREDENTIALS_INVALID", (events) => {
    const body = firstEvent(events, "ballot.credentials").body as { keys: string[] };
    body.keys.pop();
  });
  addMutation("cast-before-open", "EVENT_ORDER", (events) => {
    const open = events.findIndex((event) => event.kind === "ballot.open");
    const cast = events.findIndex((event) => event.kind === "ballot.cast");
    [events[open], events[cast]] = [events[cast]!, events[open]!];
  });
  addMutation("cast-after-close", "EVENT_ORDER", (events) => {
    const event = events.find((item) => item.kind === "ballot.cast");
    if (event === undefined) throw new Error("Missing ballot.cast event");
    events.push(structuredClone(event));
  });
  addMutation("cast-unknown-credential", "BALLOT_INVALID", (events) => {
    const event = firstCast(events);
    const ballot = event.body as Ballot;
    const originalSeed = seedForCredential(fixture, ballot.credential);
    const known = new Set(fixture.credentials.map((item) => encodeHex(item.publicKey)));
    ballot.credential = known.has("00".repeat(32)) ? "ff".repeat(32) : "00".repeat(32);
    event.body = signBallot(fixture.manifest, ballot, originalSeed);
  });
  addMutation("cast-bad-signature", "BALLOT_INVALID", (events) => {
    const ballot = firstCast(events).body as Ballot;
    ballot.sig = flipLastHex(ballot.sig);
  });
  addMutation("cast-duplicate", "BALLOT_INVALID", (events) => {
    const castIndex = events.findIndex((event) => event.kind === "ballot.cast");
    const original = events[castIndex];
    if (original === undefined) throw new Error("Missing ballot.cast event");
    events.splice(castIndex + 1, 0, {
      ...structuredClone(original),
      t: original.t + 1
    });
  });
  addMutation("cast-replay-superseded", "BALLOT_INVALID", (events) => {
    const firstIndex = events.findIndex((event) => event.kind === "ballot.cast");
    const first = events[firstIndex];
    if (first === undefined) throw new Error("Missing first ballot.cast event");
    const credential = (first.body as Ballot).credential;
    const secondIndex = events.findIndex(
      (event, index) =>
        index > firstIndex &&
        event.kind === "ballot.cast" &&
        (event.body as Ballot).credential === credential
    );
    const second = events[secondIndex];
    if (second === undefined) throw new Error("Missing revote");
    events.splice(secondIndex + 1, 0, {
      ...structuredClone(first),
      t: second.t + 1
    });
  });
  addMutation("cast-prev-chain-mismatch", "BALLOT_INVALID", (events) => {
    const firstIndex = events.findIndex((event) => event.kind === "ballot.cast");
    const first = events[firstIndex];
    if (first === undefined) throw new Error("Missing first ballot.cast event");
    const credential = (first.body as Ballot).credential;
    const second = events.find(
      (event, index) =>
        index > firstIndex &&
        event.kind === "ballot.cast" &&
        (event.body as Ballot).credential === credential
    );
    if (second === undefined) throw new Error("Missing revote");
    (second.body as Ballot).prev = "";
    resignCast(second, fixture.manifest);
  });
  addMutation("cast-range-proof-flipped-c", "BALLOT_INVALID", (events) => {
    const event = firstCast(events);
    const ballot = event.body as Ballot;
    ballot.answers[0]!.choices[0]!.proof[0]!.c = flipScalar(
      ballot.answers[0]!.choices[0]!.proof[0]!.c
    );
    resignCast(event, fixture.manifest);
  });
  addMutation("cast-sum-proof-flipped-u", "BALLOT_INVALID", (events) => {
    const event = firstCast(events);
    const ballot = event.body as Ballot;
    ballot.answers[0]!.sumProof[0]!.u = flipScalar(ballot.answers[0]!.sumProof[0]!.u);
    resignCast(event, fixture.manifest);
  });
  addMutation("cast-option-missing", "BALLOT_INVALID", (events) => {
    const event = firstCast(events);
    const ballot = event.body as Ballot;
    ballot.answers[0]!.choices.pop();
    resignCast(event, fixture.manifest);
  });
  addMutation("cast-options-reordered", "BALLOT_INVALID", (events) => {
    const event = firstCast(events);
    const ballot = event.body as Ballot;
    ballot.answers[0]!.choices.reverse();
    resignCast(event, fixture.manifest);
  });
  addMutation("cast-noncanonical-alpha", "BALLOT_INVALID", (events) => {
    const event = firstCast(events);
    const ballot = event.body as Ballot;
    ballot.answers[0]!.choices[0]!.alpha = "ff".repeat(32);
    resignCast(event, fixture.manifest);
  });
  addMutation("partial-decrypt-flipped-u", "TALLY_INVALID", (events) => {
    const body = firstEvent(events, "ballot.partial-decrypt").body as {
      decryptions: Array<{ proof: { u: string } }>;
    };
    body.decryptions[0]!.proof.u = flipScalar(body.decryptions[0]!.proof.u);
  });
  addMutation("fewer-than-threshold-partials", "TALLY_INVALID", (events) => {
    let kept = false;
    for (let index = events.length - 1; index >= 0; index -= 1) {
      if (events[index]?.kind !== "ballot.partial-decrypt") continue;
      if (!kept) kept = true;
      else events.splice(index, 1);
    }
  });
  addMutation("result-wrong-totals-cell", "TALLY_INVALID", (events) => {
    const result = firstEvent(events, "ballot.result").body as {
      totals: Record<string, Record<string, number>>;
    };
    result.totals.mayor!.alice! += 1;
  });
  addMutation("result-wrong-counted", "TALLY_INVALID", (events) => {
    const result = firstEvent(events, "ballot.result").body as { counted: number };
    result.counted += 1;
  });
  addMutation("result-trustees-not-backed-by-partials", "TALLY_INVALID", (events) => {
    for (let index = events.length - 1; index >= 0; index -= 1) {
      const event = events[index];
      if (event?.kind === "ballot.partial-decrypt") {
        const body = event.body as { index: number };
        if (body.index === 3) events.splice(index, 1);
      }
    }
    const result = firstEvent(events, "ballot.result").body as { trustees: number[] };
    result.trustees = [1, 3];
  });

  const previousBallot = [...fixture.ballots]
    .reverse()
    .find((ballot) => ballot.credential === encodeHex(fixture.credentials[1]!.publicKey));
  if (previousBallot === undefined) throw new Error("Missing previous ballot for revote");
  const revote = createBallot(
    fixture.manifest,
    jointElectionKey(fixture.commits),
    fixture.credentials[1]!.seed,
    {
      mayor: ["alice"],
      council: ["south", "east"],
      measure: ["yes", "no"]
    },
    deterministicRandom("winner-changing-revote"),
    ballotTrackerDigest(previousBallot)
  );
  const revoteAggregate = aggregateLastBallots(fixture.manifest, [...fixture.ballots, revote]);
  const digest = manifestHash(fixture.manifest);
  const revotePartials = [1, 2, 3].map((index) => {
    const secretShare = fixture.secretShares.get(index);
    if (secretShare === undefined) throw new Error("Missing trustee secret share");
    return {
      kind: "ballot.partial-decrypt",
      t: 210 + index,
      body: createPartialDecryptionBody(
        digest,
        jointElectionKey(fixture.commits),
        index,
        secretShare,
        trusteeVerificationKey(fixture.commits, index),
        fixture.manifest,
        revoteAggregate,
        deterministicRandom(`winner-changing-partial-${index}`)
      )
    };
  });
  const revoteTotals = structuredClone(fixture.totals);
  revoteTotals.mayor!.alice = 1;
  revoteTotals.mayor!.bob = 0;
  const revoteEvents = eventsFrom(fixture.bundle).filter(
    (event) => event.kind !== "ballot.partial-decrypt" && event.kind !== "ballot.result"
  );
  const closeIndex = revoteEvents.findIndex((event) => event.kind === "ballot.close");
  revoteEvents.splice(closeIndex, 0, { kind: "ballot.cast", t: 170, body: revote });
  revoteEvents.push(...revotePartials, {
    kind: "ballot.result",
    t: 220,
    body: { counted: 2, totals: revoteTotals, trustees: [1, 2] }
  });
  const validRevote = repack(revoteEvents);

  const boundaryManifest = bodyBoundManifest([50, 50, 31]);
  const boundaryPublicKey = multiplyBase(123456789n);
  const boundaryCredential = createCredential(deterministicRandom("body-bound-credential"));
  const boundarySelection = Object.create(null) as Record<string, string[]>;
  for (const question of boundaryManifest.questions) boundarySelection[question.id] = [];
  const boundaryBallot = createBallot(
    boundaryManifest,
    boundaryPublicKey,
    boundaryCredential.seed,
    boundarySelection,
    deterministicRandom("body-bound-ballot")
  );
  const shortIdManifest = bodyBoundManifest([50, 50, 31], true);
  const shortIdSelection = Object.create(null) as Record<string, string[]>;
  for (const question of shortIdManifest.questions) shortIdSelection[question.id] = [];
  const shortIdBallot = createBallot(
    shortIdManifest,
    boundaryPublicKey,
    boundaryCredential.seed,
    shortIdSelection,
    deterministicRandom("short-id-body-bound-ballot")
  );
  const bodySizeBoundary = {
    manifest: boundaryManifest,
    oversizedManifest: bodyBoundManifest([50, 50, 32]),
    publicKey: encodeElementHex(boundaryPublicKey),
    credential: encodeHex(boundaryCredential.publicKey),
    ballot: boundaryBallot,
    shortIdCase: {
      manifest: shortIdManifest,
      publicKey: encodeElementHex(boundaryPublicKey),
      credential: encodeHex(boundaryCredential.publicKey),
      ballot: shortIdBallot
    }
  };

  const prototypeManifest = fixtureManifest(1);
  prototypeManifest.questions = [
    {
      id: "__proto__",
      title: "Prototype identifier",
      min: 0,
      max: 1,
      options: [
        { id: "constructor", label: "Constructor" },
        { id: "other", label: "Other" }
      ]
    }
  ];
  const prototypeSafeFixture = await makeElectionFixture(1, prototypeManifest);

  const ristrettoMultiplications = [];
  for (let index = 0; index < 200; index += 1) {
    const seed = sha512(new TextEncoder().encode(`ballot-ristretto-vector-${index}`));
    const scalar = reduceWide(seed);
    ristrettoMultiplications.push({
      scalar: encodeScalarHex(scalar),
      element: encodeElementHex(multiplyBase(scalar))
    });
  }
  const output = {
    logKey: fixture.opts.logKey,
    valid: fixture.bundle,
    validRevote,
    prototypeSafeIds: prototypeSafeFixture.bundle,
    bodySizeBoundary,
    mutations,
    ristrettoMultiplications
  };
  const vectorPath = resolve(process.cwd(), "../../spec/vectors/ballot.json");
  const prettierOptions = (await resolveConfig(vectorPath)) ?? {};
  await writeFile(
    vectorPath,
    await format(`${JSON.stringify(output, null, 2)}\n`, {
      ...prettierOptions,
      filepath: vectorPath
    })
  );
});
