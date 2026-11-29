import { useEffect, useState } from "react";
import { Link, useParams } from "react-router";
import { motion } from "motion/react";
import { CopyField, Eyebrow, Metric, Notice, PageTitle, Panel, StatusPill } from "../components";
import { cryptoClient } from "../crypto/client";
import { formatDate, groupHex } from "../utils";
import { readableError, useElectionData, labelStatus } from "./shared";

export function ElectionPage() {
  const { id } = useParams();
  const { summary, board, error, loading } = useElectionData(id);
  const [checkpointDetails, setCheckpointDetails] = useState<{
    origin: string;
    size: string;
    root: string;
    cosigners: number;
  } | null>(null);
  const [checkpointError, setCheckpointError] = useState("");
  useEffect(() => {
    if (summary?.checkpoint === null || summary === null) return;
    void cryptoClient
      .call("checkpoint.inspect", {
        checkpoint: summary.checkpoint,
        verifierKey: summary.verifierKey,
        expectedOrigin: summary.origin
      })
      .then(setCheckpointDetails)
      .catch((cause: unknown) => setCheckpointError(readableError(cause)));
  }, [summary]);
  if (loading && summary === null)
    return (
      <main className="content-page">
        <PageTitle eyebrow="PUBLIC ELECTION" title="Opening the ledger…" />
      </main>
    );
  if (summary === null)
    return (
      <main className="content-page">
        <PageTitle eyebrow="PUBLIC ELECTION" title="This election is not here." />
        <Notice tone="danger">{error || "Check the election ID and try again."}</Notice>
        <Link className="text-link" to="/">
          Back to Glass Ballot ↗
        </Link>
      </main>
    );

  const { manifest } = summary;
  return (
    <main className="content-page election-page">
      <div className="content-topline">
        <Eyebrow>PUBLIC ELECTION / {manifest.id}</Eyebrow>
        <StatusPill
          tone={
            summary.status === "open"
              ? "success"
              : summary.status === "complete"
                ? "blue"
                : "neutral"
          }
        >
          {labelStatus(summary.status)}
        </StatusPill>
      </div>
      <div className="election-title-row">
        <div>
          <PageTitle eyebrow={manifest.org || "COMMUNITY ELECTION"} title={manifest.title}>
            <span className="mono">{manifest.id}</span>
          </PageTitle>
        </div>
        {summary.status === "open" && (
          <Link className="button button-primary" to={`/e/${manifest.id}/vote`}>
            Enter the booth <span aria-hidden="true">↗</span>
          </Link>
        )}
      </div>
      {summary.logPending && (
        <Notice tone="warning" title="Manifest publication pending">
          The election is reserved while the public log reconciles.
        </Notice>
      )}
      {error && <Notice tone="danger">{error}</Notice>}
      <div className="election-metrics">
        <Metric label="PUBLIC CASTS" value={summary.counts.casts} note="ciphertext only" />
        <Metric
          label="TRUSTEE KEYS"
          value={`${summary.counts.trusteeCommits} / ${manifest.trustees.n}`}
          note={`${manifest.trustees.k} needed to decrypt`}
        />
        <Metric
          label="VOTERS"
          value={manifest.voters}
          note={`${summary.counts.credentialChunks} public-key batches`}
        />
        <Metric
          label="PARTIALS"
          value={`${summary.counts.partialDecryptions} / ${manifest.trustees.k}`}
          note="threshold to tally"
        />
      </div>
      <div className="election-layout">
        <div className="election-main">
          <Panel className="timeline-panel">
            <div className="panel-heading">
              <Eyebrow>THE WINDOW</Eyebrow>
              <h2 className="display">A visible timeline.</h2>
            </div>
            <div className="timeline">
              <div
                className={summary.status === "open" ? "timeline-event active" : "timeline-event"}
              >
                <span className="timeline-marker" />
                <div>
                  <b>Booth opens</b>
                  <small>{formatDate(manifest.opens)}</small>
                </div>
              </div>
              <div className="timeline-event">
                <span className="timeline-marker" />
                <div>
                  <b>Booth closes</b>
                  <small>{formatDate(manifest.closes)}</small>
                </div>
              </div>
              <div
                className={
                  summary.status === "complete" ? "timeline-event active" : "timeline-event"
                }
              >
                <span className="timeline-marker" />
                <div>
                  <b>Results verified</b>
                  <small>
                    {summary.status === "complete"
                      ? "Threshold reached · result published"
                      : "Waiting for trustee shares"}
                  </small>
                </div>
              </div>
            </div>
          </Panel>
          <Panel className="board-panel">
            <div className="board-heading">
              <div>
                <Eyebrow>APPEND-ONLY RECORD</Eyebrow>
                <h2 className="display">Live board</h2>
              </div>
              <Link className="text-link" to={`/e/${manifest.id}/verify`}>
                Verify a receipt ↗
              </Link>
            </div>
            <div className="board-list" aria-live="polite">
              {board
                .slice()
                .reverse()
                .map((entry) => (
                  <motion.div
                    className="board-entry"
                    key={entry.index}
                    initial={{ opacity: 0, y: 5 }}
                    animate={{ opacity: 1, y: 0 }}
                  >
                    <span className="board-index mono">{String(entry.index).padStart(5, "0")}</span>
                    <span className="board-kind">{entry.kind.replace("ballot.", "")}</span>
                    <span className="board-time mono">
                      {new Date(entry.t * 1000).toLocaleTimeString([], {
                        hour: "2-digit",
                        minute: "2-digit"
                      })}
                    </span>
                    {entry.kind === "ballot.cast" && (
                      <span className="board-seal" aria-label="encrypted ballot">
                        ◈
                      </span>
                    )}
                  </motion.div>
                ))}
              {board.length === 0 && (
                <p className="empty-state">The first public event will appear here.</p>
              )}
            </div>
            <p className="board-note">
              <span className="proof-dot" /> Public entries are ordered, append-only, and
              independently checkable.
            </p>
          </Panel>
          {summary.status === "complete" && (
            <Panel className="results-nudge">
              <div>
                <Eyebrow>COUNT COMPLETE</Eyebrow>
                <h3 className="display">The tally is ready.</h3>
              </div>
              <Link className="button button-primary" to={`/e/${manifest.id}/results`}>
                See verified results ↗
              </Link>
            </Panel>
          )}
        </div>
        <aside className="election-side">
          <Panel>
            <Eyebrow>LOG CHECKPOINT</Eyebrow>
            <h3 className="display">One shared view.</h3>
            {summary.checkpoint ? (
              <div className="checkpoint-card">
                <span className="checkpoint-origin">
                  {checkpointDetails?.origin ?? summary.origin}
                </span>
                <div className="checkpoint-detail">
                  <span>SIZE</span>
                  <code>{checkpointDetails?.size ?? "Verifying…"}</code>
                </div>
                <div className="checkpoint-detail">
                  <span>ROOT</span>
                  <code>
                    {checkpointDetails ? groupHex(checkpointDetails.root, 8) : "Verifying…"}
                  </code>
                </div>
                <div className="checkpoint-detail">
                  <span>COSIGNERS</span>
                  <code>{checkpointDetails?.cosigners ?? "Verifying…"}</code>
                </div>
              </div>
            ) : (
              <Notice tone="warning">Waiting for the first signed checkpoint.</Notice>
            )}
            {checkpointError && (
              <Notice tone="danger" title="Checkpoint signature failed">
                {checkpointError}
              </Notice>
            )}
            <div className="sidebar-rule" />
            <CopyField
              label="VERIFIER KEY · COMPARE OUT OF BAND"
              value={summary.verifierKey}
              onCopy={(value) => void navigator.clipboard.writeText(value)}
            />
            <p className="tiny-note">
              Confirm this key through an independent channel before relying on the log.
            </p>
            <Link className="text-link" to={`/e/${manifest.id}/verify`}>
              Verify the whole election ↗
            </Link>
          </Panel>
          <Panel className="questions-panel">
            <Eyebrow>ON THE BALLOT</Eyebrow>
            <div className="ballot-question-list">
              {manifest.questions.map((question, index) => (
                <div key={question.id}>
                  <span className="mono">{String(index + 1).padStart(2, "0")}</span>
                  <b>{question.title}</b>
                  <small>
                    {question.options.length} options · choose {question.min}–{question.max}
                  </small>
                </div>
              ))}
            </div>
          </Panel>
        </aside>
      </div>
    </main>
  );
}
