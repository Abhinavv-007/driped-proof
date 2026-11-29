import {
  aggregateSecretShare,
  createBallotWithReveal,
  createCredentials,
  createTrusteeCommit,
  credentialPublicKey,
  createPartialDecryptionBody,
  createTrustee,
  createTrusteeShares,
  decryptAndVerifyShare,
  decryptBackup,
  decodeElementHex,
  decodeScalarHex,
  equal,
  encodeScalarHex,
  encryptBackup,
  jointElectionKey,
  manifestHash,
  multiplyBase,
  polynomialValue,
  secureRandomBytes,
  trusteeVerificationKey,
  validateManifest,
  verifyBallot,
  verifyBallotReveal,
  verifyElectionBundle,
  verifyTrusteeCommit
} from "@driped/ballot-crypto";
import type {
  Aggregate,
  Ballot,
  BallotManifest,
  TrusteeCommit,
  TrusteeSecrets
} from "@driped/ballot-crypto";
import {
  decodeBase64,
  encodeBase64,
  encodeHex,
  verifyCheckpoint,
  verifyReceipt
} from "@driped/proof";
import type { RpcMethod, RpcPayloads, RpcProgress, RpcRequest, RpcResponse } from "./protocol";
import { verifyTrackerReceipt } from "./tracker";
import { backupContextMatches, trusteeCommitmentMatches } from "./trustee-backup";

interface TrusteeSession {
  secrets: TrusteeSecrets;
  secretShare?: bigint;
  finalShare: boolean;
}

const trustees = new Map<string, TrusteeSession>();
const worker = self as unknown as {
  addEventListener(type: "message", listener: (event: MessageEvent<RpcRequest>) => void): void;
  postMessage(message: RpcResponse | { id: number; kind: "progress"; progress: RpcProgress }): void;
};

function fail(message: string): never {
  throw new Error(message);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function secretFromUrl(value: string): Uint8Array {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  const seed = decodeBase64(padded);
  if (seed.length !== 32) fail("Credential is malformed");
  return seed;
}

function secretToUrl(value: Uint8Array): string {
  return encodeBase64(value).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function checkedCommits(value: unknown, manifest: BallotManifest): TrusteeCommit[] {
  if (!Array.isArray(value) || value.length !== manifest.trustees.n) {
    fail("The trustee commitments are incomplete");
  }
  const commits: TrusteeCommit[] = [];
  for (const commit of value) {
    if (!verifyTrusteeCommit(manifest, commit)) fail("A trustee commitment failed verification");
    commits.push(commit);
  }
  if (new Set(commits.map((commit) => commit.index)).size !== commits.length) {
    fail("The trustee commitments contain duplicate indices");
  }
  commits.sort((left, right) => left.index - right.index);
  return commits;
}

function assertPublishedCommitMatches(
  secrets: TrusteeSecrets,
  manifest: BallotManifest,
  commits: unknown
): void {
  if (!Array.isArray(commits)) fail("The trustee commitments are invalid");
  const published = commits.find((commit) => isRecord(commit) && commit.index === secrets.index);
  if (published === undefined) return;
  if (
    !verifyTrusteeCommit(manifest, published) ||
    !trusteeCommitmentMatches(createTrusteeCommit(secrets, manifest, secureRandomBytes), published)
  ) {
    fail("Trustee backup does not match the published commitment");
  }
}

function session(handle: string): TrusteeSession {
  const found = trustees.get(handle);
  if (found === undefined) fail("Trustee session expired; restore the encrypted backup");
  return found;
}

function decodeBackupScalar(value: string): bigint {
  return decodeScalarHex(value);
}

async function dispatch<M extends RpcMethod>(
  method: M,
  payload: RpcPayloads[M],
  requestId: number
): Promise<unknown> {
  switch (method) {
    case "manifest.validate": {
      validateManifest((payload as RpcPayloads["manifest.validate"]).manifest);
      return true;
    }
    case "credentials.generate": {
      const { count } = payload as RpcPayloads["credentials.generate"];
      const credentials = createCredentials(count, secureRandomBytes);
      return credentials.map((credential) => ({
        publicKey: encodeHex(credential.publicKey),
        secret: secretToUrl(credential.seed)
      }));
    }
    case "credential.publicKey": {
      const { secret } = payload as RpcPayloads["credential.publicKey"];
      return encodeHex(credentialPublicKey(secretFromUrl(secret)));
    }
    case "ballot.create": {
      const input = payload as RpcPayloads["ballot.create"];
      validateManifest(input.manifest);
      const commits = checkedCommits(input.commits, input.manifest);
      const publicKey = jointElectionKey(commits);
      const seed = secretFromUrl(input.credentialSecret);
      return createBallotWithReveal(
        input.manifest,
        publicKey,
        seed,
        input.selection,
        secureRandomBytes,
        input.prev,
        (progress: RpcProgress) => worker.postMessage({ kind: "progress", id: requestId, progress })
      );
    }
    case "ballot.verifyReveal": {
      const input = payload as RpcPayloads["ballot.verifyReveal"];
      validateManifest(input.manifest);
      const commits = checkedCommits(input.commits, input.manifest);
      const credential =
        isRecord(input.ballot) && typeof input.ballot.credential === "string"
          ? input.ballot.credential
          : null;
      if (
        credential === null ||
        !verifyBallot(
          input.manifest,
          jointElectionKey(commits),
          input.ballot,
          new Set([credential])
        )
      ) {
        return false;
      }
      return verifyBallotReveal(
        input.manifest,
        jointElectionKey(commits),
        input.ballot as Ballot,
        input.reveal as Parameters<typeof verifyBallotReveal>[3]
      );
    }
    case "trustee.create": {
      const input = payload as RpcPayloads["trustee.create"];
      validateManifest(input.manifest);
      const created = createTrustee(input.index, input.manifest, secureRandomBytes);
      const handle = crypto.randomUUID();
      trustees.set(handle, { secrets: created.secrets, finalShare: false });
      return { handle, commit: created.commit };
    }
    case "trustee.backup": {
      const input = payload as RpcPayloads["trustee.backup"];
      validateManifest(input.manifest);
      const current = session(input.handle);
      if (input.index !== current.secrets.index) fail("Backup does not match this trustee");
      const share = current.secretShare ?? polynomialValue(current.secrets, current.secrets.index);
      return encryptBackup(
        {
          e_i: encodeScalarHex(current.secrets.e),
          a_i: current.secrets.coefficients.map(encodeScalarHex),
          s_i: encodeScalarHex(share),
          context: {
            electionId: input.manifest.id,
            manifestDigest: encodeHex(manifestHash(input.manifest)),
            trusteeIndex: input.index
          }
        },
        input.passphrase,
        secureRandomBytes
      );
    }
    case "trustee.restore": {
      const input = payload as RpcPayloads["trustee.restore"];
      const backup = await decryptBackup(
        input.encrypted as Parameters<typeof decryptBackup>[0],
        input.passphrase
      );
      validateManifest(input.manifest);
      if (backup.context === undefined) {
        fail("This backup isn't bound to an election; create a new one before committing");
      }
      if (
        !backupContextMatches(backup.context, {
          electionId: input.manifest.id,
          manifestDigest: encodeHex(manifestHash(input.manifest)),
          trusteeIndex: input.index
        })
      ) {
        fail("Backup election, manifest, or trustee seat does not match");
      }
      const e = decodeBackupScalar(backup.e_i);
      const coefficients = backup.a_i.map(decodeBackupScalar);
      if (
        !Number.isSafeInteger(input.index) ||
        input.index < 1 ||
        input.index > input.manifest.trustees.n ||
        coefficients.length !== input.manifest.trustees.k
      ) {
        fail("Backup does not match this trustee");
      }
      const secrets: TrusteeSecrets = { index: input.index, e, coefficients };
      const secretShare = decodeBackupScalar(backup.s_i);
      const commit = createTrusteeCommit(secrets, input.manifest, secureRandomBytes);
      if (!Array.isArray(input.commits)) fail("The trustee commitments are invalid");
      if (input.requireFinal) {
        const commits = checkedCommits(input.commits, input.manifest);
        assertPublishedCommitMatches(secrets, input.manifest, commits);
        if (!equal(multiplyBase(secretShare), trusteeVerificationKey(commits, input.index))) {
          fail("Backup does not contain the final verified trustee share");
        }
      } else {
        assertPublishedCommitMatches(secrets, input.manifest, input.commits);
      }
      const handle = crypto.randomUUID();
      trustees.set(handle, { secrets, secretShare, finalShare: input.requireFinal });
      return {
        handle,
        index: input.index,
        commit
      };
    }
    case "trustee.shares": {
      const input = payload as RpcPayloads["trustee.shares"];
      validateManifest(input.manifest);
      const current = session(input.handle);
      const commits = checkedCommits(input.commits, input.manifest);
      assertPublishedCommitMatches(current.secrets, input.manifest, commits);
      return createTrusteeShares(current.secrets, commits, input.manifest, secureRandomBytes);
    }
    case "trustee.finishShares": {
      const input = payload as RpcPayloads["trustee.finishShares"];
      validateManifest(input.manifest);
      const current = session(input.handle);
      const commits = checkedCommits(input.commits, input.manifest);
      assertPublishedCommitMatches(current.secrets, input.manifest, commits);
      if (!Array.isArray(input.shares) || input.shares.length !== input.manifest.trustees.n) {
        fail("Trustee shares are incomplete");
      }
      const values: bigint[] = [polynomialValue(current.secrets, current.secrets.index)];
      for (const entry of input.shares) {
        if (
          entry === null ||
          typeof entry !== "object" ||
          !("index" in entry) ||
          !("shares" in entry) ||
          typeof entry.index !== "number" ||
          !Array.isArray(entry.shares)
        ) {
          fail("Trustee shares have an invalid shape");
        }
        if (entry.index === current.secrets.index) continue;
        const sender = commits.find((commit) => commit.index === entry.index);
        const share = entry.shares.find(
          (candidate) =>
            candidate !== null &&
            typeof candidate === "object" &&
            "to" in candidate &&
            candidate.to === current.secrets.index
        );
        if (sender === undefined || share === undefined) fail("A trustee share is missing");
        values.push(
          await decryptAndVerifyShare(
            current.secrets.index,
            current.secrets.e,
            sender,
            share as Parameters<typeof decryptAndVerifyShare>[3],
            input.manifest
          )
        );
      }
      current.secretShare = aggregateSecretShare(values);
      current.finalShare = true;
      return { index: current.secrets.index, ready: true };
    }
    case "trustee.partial": {
      const input = payload as RpcPayloads["trustee.partial"];
      validateManifest(input.manifest);
      const current = session(input.handle);
      if (current.secretShare === undefined || !current.finalShare) {
        fail("Restore the final trustee backup first");
      }
      const commits = checkedCommits(input.commits, input.manifest);
      assertPublishedCommitMatches(current.secrets, input.manifest, commits);
      if (!Array.isArray(input.aggregates)) fail("Tally aggregates are invalid");
      const values: Aggregate["values"] = new Map();
      for (const question of input.manifest.questions) {
        values.set(question.id, new Map());
      }
      for (const item of input.aggregates) {
        if (
          item === null ||
          typeof item !== "object" ||
          !("q" in item) ||
          !("o" in item) ||
          !("A" in item) ||
          !("B" in item) ||
          typeof item.q !== "string" ||
          typeof item.o !== "string" ||
          typeof item.A !== "string" ||
          typeof item.B !== "string"
        ) {
          fail("Tally aggregate shape is invalid");
        }
        const row = values.get(item.q);
        if (row === undefined) fail("Tally question is unknown");
        row.set(item.o, { A: decodeElementHex(item.A), B: decodeElementHex(item.B) });
      }
      const aggregate: Aggregate = { counted: 0, values };
      return createPartialDecryptionBody(
        manifestHash(input.manifest),
        jointElectionKey(commits),
        current.secrets.index,
        current.secretShare,
        trusteeVerificationKey(commits, current.secrets.index),
        input.manifest,
        aggregate,
        secureRandomBytes
      );
    }
    case "receipt.verify": {
      const input = payload as RpcPayloads["receipt.verify"];
      return verifyReceipt(input.receipt, [input.verifierKey], {
        expectedOrigin: input.origin,
        minCosigners: input.minCosigners
      });
    }
    case "tracker.verify": {
      const input = payload as RpcPayloads["tracker.verify"];
      return verifyTrackerReceipt({
        tracker: input.tracker,
        ballot: input.ballot,
        receipt: input.receipt,
        expectedIndex: input.expectedIndex,
        verifierKey: input.verifierKey,
        origin: input.origin,
        minCosigners: input.minCosigners
      });
    }
    case "checkpoint.inspect": {
      const input = payload as RpcPayloads["checkpoint.inspect"];
      const verified = verifyCheckpoint(input.checkpoint, [input.verifierKey]);
      if (verified.checkpoint.origin !== input.expectedOrigin) fail("Checkpoint origin mismatch");
      return {
        origin: verified.checkpoint.origin,
        size: verified.checkpoint.size.toString(),
        root: encodeHex(verified.checkpoint.root),
        cosigners: verified.note.signatures.filter((signature) => signature.value.length === 72)
          .length
      };
    }
    case "bundle.verify": {
      const input = payload as RpcPayloads["bundle.verify"];
      if (!isRecord(input.bundle) || input.bundle.origin !== input.origin) {
        fail("Election bundle origin does not match the route");
      }
      return verifyElectionBundle(input.bundle, {
        logKey: input.verifierKey,
        witnessKeys: input.witnessKeys,
        minCosigners: input.minCosigners
      });
    }
    default:
      return fail("Unsupported cryptographic operation");
  }
}

worker.addEventListener("message", (event: MessageEvent<RpcRequest>) => {
  const request = event.data;
  void dispatch(request.method, request.payload, request.id).then(
    (value) => worker.postMessage({ id: request.id, ok: true, value }),
    (error: unknown) =>
      worker.postMessage({
        id: request.id,
        ok: false,
        error: error instanceof Error ? error.message : "Cryptographic operation failed"
      })
  );
});
