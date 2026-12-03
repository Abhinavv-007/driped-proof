import { useRef, useState } from "react";
import { useParams } from "react-router";
import { api } from "../api/client";
import { Button, Eyebrow, Field, Notice, PageTitle, Panel, StatusPill } from "../components";
import { cryptoClient } from "../crypto/client";
import type { Receipt } from "../model";
import {
  MAX_RECEIPT_FILE_BYTES,
  parseReceiptFile,
  RECEIPT_FILE_TOO_LARGE_MESSAGE
} from "../receipt-file";
import { downloadText, groupHex } from "../utils";
import { readableError, useElectionData } from "./shared";

export function VerifyPage() {
  const { id = "" } = useParams();
  const { summary, error: electionError, loading } = useElectionData(id);
  const receiptFileInput = useRef<HTMLInputElement>(null);
  const search = new URLSearchParams(window.location.search);
  const [tracker, setTracker] = useState(search.get("tracker") ?? "");
  const [trackerState, setTrackerState] = useState<"idle" | "working" | "valid" | "invalid">(
    "idle"
  );
  const [trackerError, setTrackerError] = useState("");
  const [bundleState, setBundleState] = useState<
    "idle" | "downloading" | "checking" | "valid" | "invalid"
  >("idle");
  const [bundleResult, setBundleResult] = useState<{
    ok: boolean;
    errors: string[];
    totals: Record<string, Record<string, number>> | null;
  } | null>(null);
  const [bundle, setBundle] = useState<unknown>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const verifyTracker = async (trackerValue = tracker, fileReceipt?: Receipt) => {
    const normalizedTracker = trackerValue.trim();
    if (summary === null || normalizedTracker === "") return;
    setTrackerState("working");
    setTrackerError("");
    try {
      const found = await api.ballotReceipt(id, normalizedTracker);
      if (
        fileReceipt !== undefined &&
        (fileReceipt.index !== found.index ||
          fileReceipt.index !== found.receipt.index ||
          fileReceipt.entry !== found.receipt.entry)
      ) {
        throw new Error(
          "The receipt file does not match the receipt returned by the API for this tracker."
        );
      }
      const entries = await api.board(id, found.index, 1);
      const entry = entries[0];
      if (entry === undefined || entry.index !== found.index || entry.kind !== "ballot.cast") {
        throw new Error("The tracker is not attached to a cast entry at the receipt index.");
      }
      const result = await cryptoClient.call("tracker.verify", {
        tracker: normalizedTracker,
        ballot: entry.body,
        receipt: fileReceipt ?? found.receipt,
        expectedIndex: found.index,
        verifierKey: summary.verifierKey,
        origin: summary.origin,
        minCosigners: 0
      });
      if (!result.ok)
        throw new Error(result.reason ?? "The tracker or inclusion proof did not verify.");
      setTrackerState("valid");
    } catch (cause) {
      setTrackerState("invalid");
      setTrackerError(readableError(cause));
    }
  };

  const openReceiptFile = async (file: File) => {
    setTrackerError("");
    try {
      if (file.size > MAX_RECEIPT_FILE_BYTES) {
        throw new Error(RECEIPT_FILE_TOO_LARGE_MESSAGE);
      }
      const parsed = parseReceiptFile(await file.text(), id);
      setTracker(parsed.tracker);
      await verifyTracker(parsed.tracker, parsed.receipt);
    } catch (cause) {
      setTrackerState("invalid");
      setTrackerError(readableError(cause));
    }
  };

  const verifyBundle = async () => {
    if (summary === null) return;
    setBusy(true);
    setError("");
    setBundleState("downloading");
    setBundleResult(null);
    try {
      const downloaded = await api.exportBundle(id);
      setBundle(downloaded);
      setBundleState("checking");
      const result = await cryptoClient.call("bundle.verify", {
        bundle: downloaded,
        verifierKey: summary.verifierKey,
        origin: summary.origin,
        witnessKeys: [],
        minCosigners: 0
      });
      setBundleResult(result);
      setBundleState(result.ok ? "valid" : "invalid");
    } catch (cause) {
      setBundleState("invalid");
      setError(readableError(cause));
    } finally {
      setBusy(false);
    }
  };

  if (loading && summary === null)
    return (
      <main className="content-page">
        <PageTitle eyebrow="LOCAL VERIFICATION" title="Finding the log…" />
      </main>
    );
  if (summary === null)
    return (
      <main className="content-page">
        <PageTitle eyebrow="LOCAL VERIFICATION" title="Election unavailable." />
        <Notice tone="danger">{electionError || "Unknown election."}</Notice>
      </main>
    );

  const stages = [
    [
      "Download signed export",
      bundleState === "downloading"
        ? "running"
        : bundleState === "checking" || bundleState === "valid" || bundleState === "invalid"
          ? "done"
          : "pending"
    ],
    [
      "Verify checkpoint & inclusion",
      bundleState === "checking"
        ? "running"
        : bundleState === "valid"
          ? "done"
          : bundleState === "invalid"
            ? "failed"
            : "pending"
    ],
    [
      "Replay election proofs",
      bundleState === "checking"
        ? "running"
        : bundleState === "valid"
          ? "done"
          : bundleState === "invalid"
            ? "failed"
            : "pending"
    ],
    [
      "Recompute the tally",
      bundleState === "valid" ? "done" : bundleState === "invalid" ? "failed" : "pending"
    ]
  ];

  return (
    <main className="content-page verify-page">
      <div className="content-topline">
        <Eyebrow>INDEPENDENT CHECK / {id}</Eyebrow>
        <StatusPill tone="blue">runs on your device</StatusPill>
      </div>
      <PageTitle eyebrow="NO TRUST REQUIRED" title="Check the proof.">
        {summary.manifest.title} · verify a single receipt or replay every election proof.
      </PageTitle>
      {electionError && <Notice tone="danger">{electionError}</Notice>}
      <div className="verify-grid">
        <Panel className="tracker-panel">
          <Eyebrow>01 / TRACKER LOOKUP</Eyebrow>
          <h2 className="display">Is your ballot here?</h2>
          <p>
            Paste the tracker from your receipt. Inclusion and checkpoint signatures are checked
            locally against the published verifier key.
          </p>
          <Field
            label="Ballot tracker"
            value={tracker}
            onChange={(event) => setTracker(event.target.value)}
            placeholder="ABCD EFGH …"
          />
          <label className="button button-secondary receipt-file-control">
            Open receipt file
            <input
              ref={receiptFileInput}
              className="receipt-file-input"
              type="file"
              accept="application/json,.json"
              aria-label="Open receipt file"
              disabled={trackerState === "working"}
              onChange={(event) => {
                const input = event.currentTarget;
                const file = input.files?.[0];
                input.value = "";
                if (file !== undefined) void openReceiptFile(file);
              }}
            />
          </label>
          <Button
            onClick={() => void verifyTracker()}
            disabled={tracker.trim() === "" || trackerState === "working"}
          >
            {trackerState === "working" ? "Checking proof…" : "Verify tracker"}
          </Button>
          {trackerState === "valid" && (
            <Notice tone="success" title="Receipt verified">
              The signed checkpoint and inclusion proof are valid for this tracker.
            </Notice>
          )}
          {trackerState === "invalid" && (
            <Notice tone="danger" title="Could not verify">
              {trackerError}
            </Notice>
          )}
          <div className="key-compare">
            <span>Verifier key · compare out of band</span>
            <code className="mono">{groupHex(summary.verifierKey, 8)}</code>
          </div>
        </Panel>
        <Panel className="full-verify-panel">
          <div className="full-verify-heading">
            <div>
              <Eyebrow>02 / FULL ELECTION</Eyebrow>
              <h2 className="display">Replay the whole count.</h2>
            </div>
            <span className="verify-stamp">↗</span>
          </div>
          <p>
            Download the public bundle, verify every cryptographic proof in the worker, then compute
            the tally from the last accepted ballot per credential.
          </p>
          <ol className="verify-stages">
            {stages.map(([label, state]) => (
              <li className={`stage-${state}`} key={label}>
                <span>
                  {state === "done"
                    ? "✓"
                    : state === "failed"
                      ? "×"
                      : state === "running"
                        ? "…"
                        : "·"}
                </span>
                <b>{label}</b>
                <small>{state === "running" ? "working locally" : state}</small>
              </li>
            ))}
          </ol>
          <Button onClick={() => void verifyBundle()} disabled={busy}>
            {busy
              ? bundleState === "downloading"
                ? "Downloading…"
                : "Verifying locally…"
              : "Verify entire election"}
          </Button>
          {error && <Notice tone="danger">{error}</Notice>}
          {bundleState === "valid" && (
            <Notice tone="success" title="Election verified">
              The signed log, ballots, trustee proofs and published totals agree.
            </Notice>
          )}
          {bundleResult?.ok === false && (
            <Notice tone="danger" title="Election proof failed">
              {bundleResult.errors[0] ?? "Bundle verification failed."}
            </Notice>
          )}
          {bundle !== null && (
            <div className="bundle-actions">
              <Button
                variant="secondary"
                onClick={() =>
                  downloadText(
                    `election-${id}.bundle.json`,
                    JSON.stringify(bundle, null, 2),
                    "application/json"
                  )
                }
              >
                Download bundle
              </Button>
              <div className="python-command">
                <span>PYTHON VERIFIER</span>
                <code>
                  python -m driped_verify ballot election-{id}.bundle.json --log-key{" "}
                  {summary.verifierKey}
                </code>
              </div>
            </div>
          )}
        </Panel>
      </div>
    </main>
  );
}
