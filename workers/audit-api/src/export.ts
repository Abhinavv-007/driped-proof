import {
  decodeBase64,
  encodeBase64,
  encodeEntry,
  encodeHex,
  jcsBytes,
  leafHash,
  nodeHash,
  parseCheckpoint,
  rootFromLeaves,
  verifyCheckpoint
} from "@driped/proof";
import { MAX_AUDIT_EXPORT_BYTES } from "@driped/audit";
import { sha256 } from "@noble/hashes/sha2.js";
import { Zip, ZipPassThrough } from "fflate";
import {
  countUnintegratedExportEvents,
  exportEntryPage,
  exportEventsAfter,
  getLog,
  markExportFailed,
  markExportReady,
  touchBuildingExport,
  updateExportCursor
} from "./data.js";
import { decryptEventPayload } from "./events.js";
import type { Env, ExportMessage, ExportRow } from "./types.js";
import { requireR2Reads, requireR2Writes } from "./r2-budget.js";

const MAX_EXPORT_EVENTS = 100_000;
const MAX_CHECKPOINT_ENTRIES = 2_000_000;
const EVENT_BATCH = 240;
const ENTRY_PAGE = 5_000;
const ENTRY_PAGES_PER_INVOCATION = 6;
const encoder = new TextEncoder();
export { MAX_EXPORT_EVENTS };

class ExportTooLargeError extends Error {}

function auditOrigin(logId: string): string {
  return `proof.driped.in/audit/${logId}`;
}

type ExportCursor =
  | {
      phase: "events";
      lastIndex: number;
      part: number;
      count: number;
      maxIndex: number | null;
      createdBefore: number;
      checkpoint: string;
      proof: string[];
      verifierKey: string;
      size: number;
      root: string;
      manifestTo: number | null;
      parts: PartMetadata[];
    }
  | {
      phase: "entries";
      part: number;
      entryPart: number;
      index: number;
      stack: Array<string | null>;
      parts: PartMetadata[];
      entryParts: PartMetadata[];
      checkpoint?: string;
      proof?: string[];
      verifierKey?: string;
      size?: number;
      root?: string;
      manifestTo?: number | null;
    }
  | {
      phase: "zip";
      part: number;
      entryPart: number;
      parts: PartMetadata[];
      entryParts: PartMetadata[];
      checkpoint: string;
      proof: string[];
      verifierKey: string;
      size: number;
      root: string;
      manifestTo: number | null;
    };

interface PartMetadata {
  size: number;
  hash: string;
}

function cursorFor(row: ExportRow): ExportCursor {
  if (row.cursor === null) {
    return {
      phase: "events",
      lastIndex: -1,
      part: 0,
      count: 0,
      maxIndex: null,
      createdBefore: row.createdAt,
      checkpoint: "",
      proof: [],
      verifierKey: "",
      size: 0,
      root: "",
      manifestTo: row.to,
      parts: []
    };
  }
  const value: unknown = JSON.parse(row.cursor);
  if (value === null || typeof value !== "object" || !("phase" in value)) {
    throw new Error("Export cursor is malformed");
  }
  if ((value as { phase: unknown }).phase === "events") {
    const eventCursor = value as Partial<Extract<ExportCursor, { phase: "events" }>> & {
      phase: "events";
    };
    return {
      phase: "events",
      lastIndex: eventCursor.lastIndex ?? -1,
      part: eventCursor.part ?? 0,
      count: eventCursor.count ?? 0,
      maxIndex: eventCursor.maxIndex ?? null,
      createdBefore: eventCursor.createdBefore ?? row.createdAt,
      checkpoint: eventCursor.checkpoint ?? "",
      proof: eventCursor.proof ?? [],
      verifierKey: eventCursor.verifierKey ?? "",
      size: eventCursor.size ?? 0,
      root: eventCursor.root ?? "",
      manifestTo: eventCursor.manifestTo ?? null,
      parts: eventCursor.parts ?? []
    };
  }
  if ((value as { phase: unknown }).phase === "entries") {
    const entryCursor = value as Partial<Extract<ExportCursor, { phase: "entries" }>> & {
      phase: "entries";
    };
    return {
      ...entryCursor,
      phase: "entries",
      parts: entryCursor.parts ?? [],
      entryParts: entryCursor.entryParts ?? []
    } as ExportCursor;
  }
  if ((value as { phase: unknown }).phase === "zip") {
    const zipCursor = value as Partial<Extract<ExportCursor, { phase: "zip" }>> & {
      phase: "zip";
    };
    return {
      ...zipCursor,
      phase: "zip",
      parts: zipCursor.parts ?? [],
      entryParts: zipCursor.entryParts ?? []
    } as ExportCursor;
  }
  throw new Error("Export cursor phase is invalid");
}

function partKey(row: ExportRow, part: number): string {
  return `exports/${row.tenantId}/${row.logId}/${row.exportId}/part-${part}.jsonl`;
}

function entryPartKey(row: ExportRow, part: number): string {
  return `exports/${row.tenantId}/${row.logId}/${row.exportId}/entry-part-${part}.jsonl`;
}

function zipKey(row: ExportRow): string {
  return `exports/${row.tenantId}/${row.logId}/${row.exportId}`;
}

async function enqueue(env: Env, message: ExportMessage): Promise<void> {
  await env.AUDIT_EXPORT.send(message);
}

function appendLeaf(stack: Array<Uint8Array | undefined>, data: Uint8Array): void {
  let level = 0;
  let hash = leafHash(data);
  while (stack[level] !== undefined) {
    hash = nodeHash(stack[level] as Uint8Array, hash);
    stack[level] = undefined;
    level += 1;
  }
  stack[level] = hash;
}

function finishRoot(stack: readonly (Uint8Array | undefined)[]): Uint8Array {
  let root: Uint8Array | undefined;
  for (const part of stack) {
    if (part !== undefined) root = root === undefined ? part : nodeHash(part, root);
  }
  return root ?? rootFromLeaves([]);
}

async function advanceEntries(
  env: Env,
  row: ExportRow,
  cursor: Extract<ExportCursor, { phase: "entries" }>,
  message: ExportMessage
): Promise<void> {
  let current = cursor;
  if (current.checkpoint === undefined) {
    const origin = auditOrigin(row.logId);
    const latest = await env.PROOF.consistency(origin, 0n);
    const checkpoint = parseCheckpoint(latest.checkpoint);
    const verifierKey = await env.PROOF.verifierKey(origin);
    const verified = verifyCheckpoint(latest.checkpoint, [verifierKey]);
    if (verified.verifiedKeys.length === 0 || checkpoint.origin !== origin) {
      throw new Error("Export checkpoint failed verification");
    }
    if (checkpoint.size > BigInt(MAX_CHECKPOINT_ENTRIES)) {
      throw new Error("Export checkpoint exceeds the entry cap");
    }
    current = {
      ...current,
      checkpoint: latest.checkpoint,
      proof: latest.proof,
      verifierKey,
      size: Number(checkpoint.size),
      root: encodeBase64(checkpoint.root)
    };
  }

  const stack = current.stack.map((item) => (item === null ? undefined : decodeBase64(item)));
  let index = current.index;
  let entryPart = current.entryPart;
  let entryParts = current.entryParts;
  let pages = 0;
  const lines: Uint8Array[] = [];
  let length = 0;
  while (index < (current.size ?? 0) && pages < ENTRY_PAGES_PER_INVOCATION) {
    const rows = await exportEntryPage(
      row.tenantId,
      row.logId,
      index,
      current.size ?? 0,
      ENTRY_PAGE,
      env.DB
    );
    if (rows.length === 0 || rows[0]?.index !== index) {
      throw new Error("Export entry sequence has a gap");
    }
    for (const entry of rows) {
      if (entry.index !== index) throw new Error("Export entry sequence is not contiguous");
      appendLeaf(stack, encodeEntry({ v: 1, kind: "audit.event", t: entry.t, c: entry.c }));
      const line = jcsBytes(entry);
      const newline = encoder.encode("\n");
      lines.push(line, newline);
      length += line.length + newline.length;
      index += 1;
    }
    pages += 1;
  }
  if (pages > 0) {
    const page = new Uint8Array(length);
    let offset = 0;
    for (const line of lines) {
      page.set(line, offset);
      offset += line.length;
    }
    await requireR2Writes(env);
    await env.EVENTS.put(entryPartKey(row, entryPart), page);
    entryParts = [...entryParts, { size: page.length, hash: encodeHex(sha256(page)) }];
    entryPart += 1;
  }

  current = {
    ...current,
    index,
    entryPart,
    entryParts,
    stack: stack.map((item) => (item === undefined ? null : encodeBase64(item)))
  };
  if (index < (current.size ?? 0)) {
    const updated = await updateExportCursor(row.exportId, JSON.stringify(current), env.DB);
    if (!updated) {
      if (pages > 0)
        await env.EVENTS.delete(entryPartKey(row, entryPart - 1)).catch(() => undefined);
      return;
    }
    await enqueue(env, message);
    return;
  }

  const root = finishRoot(stack);
  if (encodeBase64(root) !== current.root) {
    throw new Error("Export entries do not match the checkpoint root");
  }
  const zipCursor: ExportCursor = {
    phase: "zip",
    part: current.part,
    entryPart: current.entryPart,
    parts: current.parts,
    entryParts: current.entryParts,
    checkpoint: current.checkpoint as string,
    proof: current.proof as string[],
    verifierKey: current.verifierKey as string,
    size: current.size as number,
    root: current.root as string,
    manifestTo: current.manifestTo ?? row.to
  };
  const updated = await updateExportCursor(row.exportId, JSON.stringify(zipCursor), env.DB);
  if (!updated) {
    if (pages > 0) await env.EVENTS.delete(entryPartKey(row, entryPart - 1)).catch(() => undefined);
    return;
  }
  await enqueue(env, message);
}

async function appendZipFile(
  zip: Zip,
  writePending: () => Promise<void>,
  name: string,
  bytes: Uint8Array
): Promise<void> {
  const file = new ZipPassThrough(name);
  zip.add(file);
  for (let offset = 0; offset < bytes.length; offset += 256 * 1024) {
    file.push(bytes.subarray(offset, Math.min(bytes.length, offset + 256 * 1024)));
    await writePending();
  }
  file.push(new Uint8Array(), true);
  await writePending();
}

function storedZipSize(files: Array<{ name: string; size: number }>): number {
  let size = 22;
  for (const file of files) {
    const nameLength = encoder.encode(file.name).length;
    size += 30 + nameLength + file.size + 16 + 46 + nameLength;
  }
  if (!Number.isSafeInteger(size) || size > 0xffff_ffff) {
    throw new Error("Audit export exceeds the ZIP size limit");
  }
  if (size > MAX_AUDIT_EXPORT_BYTES) throw new ExportTooLargeError();
  return size;
}

async function zipExport(
  env: Env,
  row: ExportRow,
  cursor: Extract<ExportCursor, { phase: "zip" }>
): Promise<void> {
  const log = await getLog(row.tenantId, row.logId, env.DB);
  if (log === null) throw new Error("Export log is missing");
  if (cursor.parts.length !== cursor.part || cursor.entryParts.length !== cursor.entryPart) {
    throw new Error("Export part metadata is incomplete");
  }
  const hashes: Record<string, string> = {};
  const zipFiles: Array<{ name: string; size: number }> = [];
  for (let part = 0; part < cursor.part; part += 1) {
    const metadata = cursor.parts[part];
    if (metadata === undefined) throw new Error("Export part metadata is missing");
    const name = `parts/part-${part}.jsonl`;
    hashes[name] = metadata.hash;
    zipFiles.push({ name, size: metadata.size });
  }

  const verifyText = encoder.encode(
    "Verify entries.jsonl against the signed checkpoint root, then verify each event commitment.\n"
  );
  hashes["VERIFY.md"] = encodeHex(sha256(verifyText));
  const placeholderManifest = jcsBytes({
    format: "driped-audit-export-v2",
    logId: row.logId,
    mode: log.mode,
    from: row.from,
    to: cursor.manifestTo,
    origin: auditOrigin(row.logId),
    checkpoint: cursor.checkpoint,
    checkpointSize: cursor.size,
    checkpointRoot: cursor.root,
    verifierKey: cursor.verifierKey,
    consistency: { fromSize: 0, proof: cursor.proof },
    files: { ...hashes, "entries.jsonl": "0".repeat(64) }
  });
  const entriesSize = cursor.entryParts.reduce((total, item) => total + item.size, 0);
  zipFiles.push(
    { name: "entries.jsonl", size: entriesSize },
    { name: "manifest.json", size: placeholderManifest.length },
    { name: "VERIFY.md", size: verifyText.length }
  );
  const stream = new FixedLengthStream(storedZipSize(zipFiles));
  const attemptKey = `${zipKey(row)}/${crypto.randomUUID()}.zip`;
  await requireR2Writes(env);
  const upload = env.EVENTS.put(attemptKey, stream.readable, {
    httpMetadata: { contentType: "application/zip" }
  });
  const writer = stream.writable.getWriter();
  let writeChain = Promise.resolve();
  let writeError: unknown;
  const zip = new Zip((error, data) => {
    if (error !== null) {
      writeError = error;
      return;
    }
    writeChain = writeChain.then(() => writer.write(data));
  });
  const flush = async (): Promise<void> => {
    await writeChain;
    if (writeError !== undefined) throw writeError;
  };

  try {
    for (let part = 0; part < cursor.part; part += 1) {
      const key = partKey(row, part);
      await requireR2Reads(env);
      const object = await env.EVENTS.get(key);
      if (object === null) throw new Error("Export part is missing");
      const bytes = new Uint8Array(await object.arrayBuffer());
      const metadata = cursor.parts[part];
      if (
        metadata === undefined ||
        metadata.size !== bytes.length ||
        metadata.hash !== encodeHex(sha256(bytes))
      ) {
        throw new Error("Export part does not match its metadata");
      }
      await appendZipFile(zip, flush, `parts/part-${part}.jsonl`, bytes);
    }

    const entryFile = new ZipPassThrough("entries.jsonl");
    zip.add(entryFile);
    const digest = sha256.create();
    for (let part = 0; part < cursor.entryPart; part += 1) {
      await requireR2Reads(env);
      const object = await env.EVENTS.get(entryPartKey(row, part));
      if (object === null) throw new Error("Export entry page is missing");
      const bytes = new Uint8Array(await object.arrayBuffer());
      const metadata = cursor.entryParts[part];
      if (
        metadata === undefined ||
        metadata.size !== bytes.length ||
        metadata.hash !== encodeHex(sha256(bytes))
      ) {
        throw new Error("Export entry page does not match its metadata");
      }
      digest.update(bytes);
      entryFile.push(bytes);
      await flush();
    }
    entryFile.push(new Uint8Array(), true);
    await flush();
    hashes["entries.jsonl"] = encodeHex(digest.digest());

    const manifest = {
      format: "driped-audit-export-v2",
      logId: row.logId,
      mode: log.mode,
      from: row.from,
      to: cursor.manifestTo,
      origin: auditOrigin(row.logId),
      checkpoint: cursor.checkpoint,
      checkpointSize: cursor.size,
      checkpointRoot: cursor.root,
      verifierKey: cursor.verifierKey,
      consistency: { fromSize: 0, proof: cursor.proof },
      files: hashes
    };
    const manifestBytes = jcsBytes(manifest);
    if (manifestBytes.length !== placeholderManifest.length) {
      throw new Error("Export manifest size changed");
    }
    await appendZipFile(zip, flush, "manifest.json", manifestBytes);
    await appendZipFile(zip, flush, "VERIFY.md", verifyText);
    zip.end();
    await flush();
    await writer.close();
    await upload;
  } catch (error) {
    await writer.abort(error).catch(() => undefined);
    await upload.catch(() => undefined);
    if ((await getExportById(row.exportId, env))?.state === "ready") {
      await env.EVENTS.delete(attemptKey).catch(() => undefined);
      return;
    }
    throw error;
  }

  const tempKeys = [
    ...Array.from({ length: cursor.part }, (_, part) => partKey(row, part)),
    ...Array.from({ length: cursor.entryPart }, (_, part) => entryPartKey(row, part))
  ];
  const markedReady = await markExportReady(row.exportId, attemptKey, env.DB);
  if (!markedReady) await env.EVENTS.delete(attemptKey).catch(() => undefined);
  if (tempKeys.length > 0) await env.EVENTS.delete(tempKeys).catch(() => undefined);
}

export async function processAuditExport(env: Env, message: ExportMessage): Promise<void> {
  await requireR2Reads(env);
  await requireR2Writes(env);
  const row = await getExportById(message.exportId, env);
  if (row === null || row.state !== "building") return;
  await touchBuildingExport(row.exportId, Date.now(), env.DB);
  const cursor = cursorFor(row);

  if (cursor.phase === "events") {
    const pending = await countUnintegratedExportEvents(
      row.tenantId,
      row.logId,
      row.from,
      row.to,
      cursor.createdBefore,
      env.DB
    );
    if (pending > 0) throw new Error("Export events are not integrated yet");
    const rows = await exportEventsAfter(
      row.tenantId,
      row.logId,
      row.from,
      row.to,
      cursor.lastIndex,
      cursor.size,
      EVENT_BATCH,
      env.DB
    );
    if (rows.length > EVENT_BATCH) throw new Error("Export event batch exceeded its bound");
    if (rows.length > 0) {
      if (cursor.count + rows.length > MAX_EXPORT_EVENTS) {
        throw new Error("Export event count exceeds its cap");
      }
      const dekCache = new Map<string, Promise<Uint8Array | null>>();
      const lines: Uint8Array[] = [];
      for (const event of rows) {
        if (event.logIndex === null) throw new Error("Export event is missing its index");
        const value =
          event.mode === "hosted" ? await decryptEventPayload(env, event, dekCache) : null;
        const record =
          event.mode === "hosted"
            ? value !== null && "erased" in value
              ? { index: event.logIndex, erased: true }
              : value === null
                ? { index: event.logIndex, erased: true }
                : { index: event.logIndex, event: value.event, salt: value.salt }
            : { index: event.logIndex };
        lines.push(jcsBytes(record), encoder.encode("\n"));
      }
      const size = lines.reduce((sum, line) => sum + line.length, 0);
      const bytes = new Uint8Array(size);
      let offset = 0;
      for (const line of lines) {
        bytes.set(line, offset);
        offset += line.length;
      }
      await requireR2Writes(env);
      await env.EVENTS.put(partKey(row, cursor.part), bytes);
      const lastIndex = rows.at(-1)?.logIndex;
      if (lastIndex === undefined || lastIndex === null)
        throw new Error("Missing export cursor index");
      const next: ExportCursor = {
        phase: "events",
        lastIndex,
        part: cursor.part + 1,
        count: cursor.count + rows.length,
        maxIndex: cursor.maxIndex,
        createdBefore: cursor.createdBefore,
        checkpoint: cursor.checkpoint,
        proof: cursor.proof,
        verifierKey: cursor.verifierKey,
        size: cursor.size,
        root: cursor.root,
        manifestTo: cursor.manifestTo,
        parts: [...cursor.parts, { size: bytes.length, hash: encodeHex(sha256(bytes)) }]
      };
      if (!(await updateExportCursor(row.exportId, JSON.stringify(next), env.DB))) {
        await env.EVENTS.delete(partKey(row, cursor.part)).catch(() => undefined);
        return;
      }
      await enqueue(env, message);
      return;
    }
    const next: ExportCursor = {
      phase: "entries",
      part: cursor.part,
      entryPart: 0,
      index: 0,
      stack: [],
      parts: cursor.parts,
      entryParts: [],
      checkpoint: cursor.checkpoint,
      proof: cursor.proof,
      verifierKey: cursor.verifierKey,
      size: cursor.size,
      root: cursor.root,
      manifestTo: cursor.manifestTo
    };
    if (!(await updateExportCursor(row.exportId, JSON.stringify(next), env.DB))) return;
    await enqueue(env, message);
    return;
  }

  if (cursor.phase === "entries") {
    await advanceEntries(env, row, cursor, message);
    return;
  }

  try {
    await zipExport(env, row, cursor);
  } catch (error) {
    if (!(error instanceof ExportTooLargeError)) throw error;
    await markExportFailed(row.exportId, env.DB, "export_too_large");
  }
}

async function getExportById(exportId: string, env: Env): Promise<ExportRow | null> {
  const row = await env.DB.prepare(
    "SELECT export_id, tenant_id, log_id, state, error_code, object_key, from_ts, to_ts, cursor, created_at FROM audit_exports WHERE export_id = ?"
  )
    .bind(exportId)
    .first<{
      export_id: string;
      tenant_id: string;
      log_id: string;
      state: ExportRow["state"];
      error_code: string | null;
      object_key: string | null;
      from_ts: number | null;
      to_ts: number | null;
      cursor: string | null;
      created_at: number;
    }>();
  return row === null
    ? null
    : {
        exportId: row.export_id,
        tenantId: row.tenant_id,
        logId: row.log_id,
        state: row.state,
        errorCode: row.error_code,
        objectKey: row.object_key,
        from: row.from_ts,
        to: row.to_ts,
        cursor: row.cursor,
        createdAt: row.created_at
      };
}
