import { useMemo, useRef, useState } from "react";
import { Link, useParams } from "react-router";
import { motion, useReducedMotion } from "motion/react";
import {
  api,
  ApiError,
  assertBallotIdentity,
  expectedBallotOrigin,
  pinnedLogKey
} from "../api/client";
import { initialCredential } from "../credential";
import { Button, Eyebrow, Field, Notice, PageTitle, Panel, StatusPill } from "../components";
import { cryptoClient } from "../crypto/client";
import type { CastResponse } from "../model";
import {
  completeQuestionSelection,
  downloadText,
  formatDate,
  selectionIsValid,
  toggleSelection
} from "../utils";
import { readableError, useElectionData, boardBodies, labelStatus, ScrambleText } from "./shared";
import type { SealedBallot } from "./shared";

interface SetupProof {
  setupReceipts: unknown[];
  verifierKey: string;
  origin: string;
  minCosigners: number;
}

export function VotePage() {
  const { id = "" } = useParams();
  const { summary, board, error: electionError, loading } = useElectionData(id);
  const [credential, setCredential] = useState(initialCredential);
  const [credentialDraft, setCredentialDraft] = useState("");
  const [selection, setSelection] = useState<Record<string, string[]>>(
    () => Object.create(null) as Record<string, string[]>
  );
  const [sealed, setSealed] = useState<SealedBallot | null>(null);
  const [audit, setAudit] = useState(false);
  const [castReceipt, setCastReceipt] = useState<CastResponse | null>(null);
  const [progress, setProgress] = useState({ completed: 0, total: 0, option: "" });
  const [working, setWorking] = useState(false);
  const [sealing, setSealing] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const reduce = useReducedMotion();
  const setupProofs = useRef(new Map<string, SetupProof>());

  const commits = useMemo(() => boardBodies(board, "ballot.trustee-commit"), [board]);
  const allSelected =
    summary !== null &&
    summary.manifest.questions.every((question) =>
      selectionIsValid(question, selection[question.id] ?? [])
    );

  const setupProofForElection = async (): Promise<SetupProof> => {
    if (summary === null) throw new Error("The election is unavailable.");
    const expectedOrigin = expectedBallotOrigin(id);
    assertBallotIdentity(id, summary.origin, summary.verifierKey, pinnedLogKey(expectedOrigin));
    const cached = setupProofs.current.get(id);
    if (
      cached !== undefined &&
      cached.origin === summary.origin &&
      cached.verifierKey === summary.verifierKey
    ) {
      return cached;
    }
    const entries = await Promise.all(
      Array.from({ length: summary.manifest.trustees.n + 1 }, (_, index) =>
        api.entryReceipt(id, index)
      )
    );
    if (entries.some((entry, index) => entry.index !== index)) {
      throw new Error("The published election setup receipts have unexpected indices.");
    }
    return {
      setupReceipts: entries.map((entry) => entry.receipt),
      verifierKey: summary.verifierKey,
      origin: summary.origin,
      minCosigners: 0
    };
  };

  const sealBallot = async (prev?: string) => {
    if (summary === null || credential === null || credential === "") return null;
    setWorking(true);
    setSealing(true);
    setError("");
    setAudit(false);
    try {
      const setup = await setupProofForElection();
      const publicKey = await cryptoClient.call("credential.publicKey", { secret: credential });
      const expectedPrev = prev ?? (await api.lastTracker(id, publicKey)).lastTracker;
      const created = await cryptoClient.call(
        "ballot.create",
        {
          manifest: summary.manifest,
          commits,
          ...setup,
          credentialSecret: credential,
          selection: completeQuestionSelection(summary.manifest.questions, selection),
          prev: expectedPrev
        },
        (event) => {
          setProgress({ completed: event.completed, total: event.total, option: event.option });
        }
      );
      setupProofs.current.set(id, setup);
      setSealed(created);
      setNotice("Fresh encryption complete. Choose cast or challenge this ballot.");
      return created;
    } catch (cause) {
      setError(readableError(cause));
      return null;
    } finally {
      setSealing(false);
      setWorking(false);
    }
  };

  const castBallot = async (candidate = sealed, retry = 0) => {
    if (candidate === null) return;
    setWorking(true);
    setError("");
    try {
      const receipt = await api.cast(id, candidate.ballot);
      setCastReceipt(receipt);
      setNotice("Your sealed ballot is in the public log.");
    } catch (cause) {
      if (
        cause instanceof ApiError &&
        cause.status === 409 &&
        cause.code === "stale_prev" &&
        retry === 0 &&
        credential !== null &&
        summary !== null
      ) {
        try {
          const publicKey = await cryptoClient.call("credential.publicKey", { secret: credential });
          const next = await api.lastTracker(id, publicKey);
          const fresh = await sealBallot(next.lastTracker);
          if (fresh !== null) await castBallot(fresh, 1);
        } catch (refreshError) {
          setError(readableError(refreshError));
        }
      } else {
        setError(readableError(cause));
      }
    } finally {
      setWorking(false);
    }
  };

  const challenge = async () => {
    if (sealed === null || summary === null) return;
    setWorking(true);
    setError("");
    try {
      const setup = await setupProofForElection();
      const verified = await cryptoClient.call("ballot.verifyReveal", {
        manifest: summary.manifest,
        commits,
        ...setup,
        ballot: sealed.ballot,
        reveal: sealed.reveal
      });
      setupProofs.current.set(id, setup);
      if (!verified) throw new Error("The local Benaloh challenge did not verify.");
      setAudit(true);
      setNotice("Challenge verified locally. This ballot has not been cast.");
    } catch (cause) {
      setError(readableError(cause));
    } finally {
      setWorking(false);
    }
  };

  if (loading && summary === null)
    return (
      <main className="content-page">
        <PageTitle eyebrow="THE BOOTH" title="Preparing your ballot…" />
      </main>
    );
  if (summary === null)
    return (
      <main className="content-page">
        <PageTitle eyebrow="THE BOOTH" title="Election unavailable." />
        <Notice tone="danger">{electionError || "Unknown election."}</Notice>
      </main>
    );

  const { manifest } = summary;
  const canVoteNow =
    summary.status === "open" &&
    Date.now() / 1000 >= manifest.opens &&
    Date.now() / 1000 < manifest.closes;

  return (
    <main className="content-page booth-page">
      <div className="content-topline">
        <Eyebrow>PRIVATE BOOTH / {manifest.id}</Eyebrow>
        <StatusPill tone={canVoteNow ? "success" : "warning"}>
          {canVoteNow ? "booth open" : labelStatus(summary.status)}
        </StatusPill>
      </div>
      <PageTitle eyebrow={manifest.org || "SECRET BALLOT"} title="Your choice stays yours.">
        {manifest.title} · encrypted here, verified everywhere.
      </PageTitle>
      {electionError && <Notice tone="danger">{electionError}</Notice>}
      {error && (
        <Notice tone="danger" title="Ballot not published">
          {error}
        </Notice>
      )}
      {notice && (
        <p className="inline-note" role="status">
          {notice}
        </p>
      )}
      {castReceipt ? (
        <Panel className="tracker-reveal">
          <motion.div
            className="tracker-glow"
            initial={{ scale: 0.8, opacity: 0 }}
            animate={{ scale: 1, opacity: 1 }}
            transition={{ duration: reduce ? 0 : 0.35 }}
          />
          <div className="tracker-check">✓</div>
          <Eyebrow>CAST / PROOF RECEIVED</Eyebrow>
          <div className="cast-proof-path" aria-label="Ballot added to the public ledger">
            <motion.span
              initial={{ x: "-140%" }}
              animate={{ x: "0%" }}
              transition={{ duration: reduce ? 0 : 0.5 }}
            />
            <i />
            <i />
            <i />
            <b>MERKLE LOG</b>
          </div>
          <h2 className="display">Your ballot is counted.</h2>
          <p>
            Keep this tracker. It lets you check that your encrypted ballot is in the public log.
          </p>
          <div className="tracker-value mono">{castReceipt.tracker}</div>
          <div className="button-row centered">
            <Button
              variant="secondary"
              onClick={() =>
                downloadText(
                  `receipt-${manifest.id}-${castReceipt.index}.json`,
                  JSON.stringify(
                    {
                      v: 1,
                      election: manifest.id,
                      tracker: castReceipt.tracker,
                      receipt: castReceipt.receipt
                    },
                    null,
                    2
                  ),
                  "application/json"
                )
              }
            >
              Download receipt
            </Button>
            <Link
              className="button button-primary"
              to={`/e/${manifest.id}/verify?tracker=${encodeURIComponent(castReceipt.tracker)}`}
            >
              Verify receipt ↗
            </Link>
          </div>
          {canVoteNow && (
            <Button
              variant="quiet"
              onClick={() => {
                setCastReceipt(null);
                setSealed(null);
                setNotice("You can cast a new ballot. It will extend your previous tracker.");
              }}
            >
              Cast a revote
            </Button>
          )}
        </Panel>
      ) : (
        <div className="booth-layout">
          <div className="booth-main">
            {credential === null || credential === "" ? (
              <Panel className="credential-entry">
                <Eyebrow>YOUR PRIVATE KEY</Eyebrow>
                <h2 className="display">Enter the link from your invitation.</h2>
                <p>
                  Paste only the secret after <code>#c=</code>. It is removed from the address bar
                  immediately and never sent to the log.
                </p>
                <Field
                  label="Credential secret"
                  type="password"
                  value={credentialDraft}
                  onChange={(event) => setCredentialDraft(event.target.value.trim())}
                  autoComplete="off"
                />
                <Button
                  onClick={() => {
                    if (/^[A-Za-z0-9_-]{43}$/.test(credentialDraft)) {
                      setCredential(credentialDraft);
                      setCredentialDraft("");
                      setError("");
                    } else setError("Credential secret must be 43 base64url characters.");
                  }}
                >
                  Unlock private ballot
                </Button>
              </Panel>
            ) : !canVoteNow ? (
              <Panel>
                <Eyebrow>THE BOOTH IS CLOSED</Eyebrow>
                <h2 className="display">Your election window is not open.</h2>
                <p>
                  It opens {formatDate(manifest.opens)} and closes {formatDate(manifest.closes)}.
                </p>
              </Panel>
            ) : (
              <>
                <Panel className="selection-panel">
                  <div className="panel-heading">
                    <Eyebrow>MAKE YOUR CHOICE</Eyebrow>
                    <h2 className="display">Take your time.</h2>
                  </div>
                  {manifest.questions.map((question, questionIndex) => {
                    const selected = selection[question.id] ?? [];
                    return (
                      <fieldset className="ballot-question" key={question.id}>
                        <legend>
                          <span className="question-number mono">
                            {String(questionIndex + 1).padStart(2, "0")}
                          </span>
                          <span>{question.title}</span>
                          <small>
                            Select {question.min}–{question.max}
                          </small>
                        </legend>
                        <div className="ballot-options">
                          {question.options.map((option, optionIndex) => {
                            const checked = selected.includes(option.id);
                            return (
                              <button
                                className={checked ? "ballot-option selected" : "ballot-option"}
                                type="button"
                                key={option.id}
                                aria-label={`${option.label}, option ${String.fromCharCode(
                                  65 + optionIndex
                                )}`}
                                aria-pressed={checked}
                                disabled={sealed !== null || working}
                                onClick={() =>
                                  setSelection(
                                    (current) =>
                                      Object.assign(Object.create(null), current, {
                                        [question.id]: toggleSelection(
                                          question,
                                          current[question.id] ?? [],
                                          option.id
                                        )
                                      }) as Record<string, string[]>
                                  )
                                }
                              >
                                <span className="option-radio">{checked && <i />}</span>
                                <span className="option-letter mono">
                                  {String.fromCharCode(65 + optionIndex)}
                                </span>
                                <span className="option-label">
                                  <ScrambleText text={option.label} active={sealing} />
                                </span>
                                <span className="option-spark">✳</span>
                              </button>
                            );
                          })}
                        </div>
                        <p
                          className={
                            selected.length < question.min || selected.length > question.max
                              ? "selection-count invalid"
                              : "selection-count"
                          }
                        >
                          {selected.length} selected <span>·</span> choose {question.min} to{" "}
                          {question.max}
                        </p>
                      </fieldset>
                    );
                  })}
                  <div className="selection-footer">
                    <span className="privacy-line">
                      <span className="proof-dot" /> Your selections stay in this tab.
                    </span>
                    <Button
                      onClick={() => void sealBallot()}
                      disabled={!allSelected || working || commits.length !== manifest.trustees.n}
                    >
                      {working ? "Sealing…" : "Review & seal"} <span aria-hidden="true">→</span>
                    </Button>
                  </div>
                </Panel>
                {working && sealed === null && progress.total > 0 && (
                  <motion.div
                    initial={{ opacity: 0, y: 12 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ duration: reduce ? 0 : 0.22 }}
                  >
                    <Panel className="seal-panel sealing-panel">
                      <div className="seal-topline">
                        <Eyebrow>ENCRYPTION / PROOF GENERATION</Eyebrow>
                        <span className="mono">
                          {progress.completed} / {progress.total}
                        </span>
                      </div>
                      <h2 className="display">Sealing your ballot…</h2>
                      <div
                        className="seal-track"
                        role="progressbar"
                        aria-label="Ballot proof generation"
                        aria-valuenow={progress.completed}
                        aria-valuemin={0}
                        aria-valuemax={progress.total}
                      >
                        <motion.span
                          animate={{ scaleX: progress.completed / progress.total }}
                          transition={{ duration: reduce ? 0 : 0.2 }}
                        />
                      </div>
                      <p>Encrypting {progress.option || "your choices"} with a fresh proof.</p>
                    </Panel>
                  </motion.div>
                )}
                {sealed && (
                  <Panel className="seal-panel">
                    <div className="seal-topline">
                      <Eyebrow>ENCRYPTION / PROOF GENERATION</Eyebrow>
                      <span className="mono">
                        {progress.completed} / {progress.total || 0}
                      </span>
                    </div>
                    <h2 className="display">
                      {working
                        ? "Sealing your ballot…"
                        : audit
                          ? "Challenge revealed."
                          : "Sealed. Your move."}
                    </h2>
                    <div
                      className="seal-track"
                      role="progressbar"
                      aria-valuenow={progress.completed}
                      aria-valuemin={0}
                      aria-valuemax={Math.max(1, progress.total)}
                    >
                      <motion.span
                        animate={{
                          scaleX: progress.total > 0 ? progress.completed / progress.total : 0
                        }}
                        transition={{ duration: reduce ? 0 : 0.2 }}
                      />
                    </div>
                    <p>
                      {working
                        ? `Encrypting ${progress.option || "your choices"} with a fresh proof.`
                        : "Every option has a range proof. No choice is readable in the published ballot."}
                    </p>
                    {audit ? (
                      <div className="audit-reveal">
                        <Notice tone="success" title="Benaloh challenge passed">
                          The ballot was verified locally and discarded. Its plaintext and
                          randomness are shown below.
                        </Notice>
                        <pre className="code-block">{JSON.stringify(sealed.reveal, null, 2)}</pre>
                        <Button
                          variant="secondary"
                          onClick={() => {
                            setSealed(null);
                            setAudit(false);
                            setProgress({ completed: 0, total: 0, option: "" });
                            setNotice("Challenge discarded. You can change your choices.");
                          }}
                        >
                          Discard challenge & change choices
                        </Button>
                      </div>
                    ) : (
                      <div className="button-row">
                        <Button onClick={() => void castBallot()} disabled={working}>
                          Cast encrypted ballot
                        </Button>
                        <Button
                          variant="secondary"
                          onClick={() => void challenge()}
                          disabled={working}
                        >
                          Audit / Benaloh challenge
                        </Button>
                        <Button
                          variant="secondary"
                          onClick={() => {
                            setSealed(null);
                            setAudit(false);
                            setProgress({ completed: 0, total: 0, option: "" });
                            setNotice("Sealed ballot discarded. You can change your choices.");
                          }}
                          disabled={working}
                        >
                          Change choices
                        </Button>
                      </div>
                    )}
                  </Panel>
                )}
              </>
            )}
          </div>
          <aside className="booth-aside">
            <Panel className="booth-privacy">
              <Eyebrow>YOUR BALLOT, IN GLASS</Eyebrow>
              <div className="privacy-icon" aria-hidden="true">
                ◈
              </div>
              <h3 className="display">
                Private in.
                <br />
                Provable out.
              </h3>
              <ul>
                <li>Encryption happens in a worker on your device.</li>
                <li>Audit challenges reveal a ballot but never cast it.</li>
                <li>A receipt proves your sealed vote reached the log.</li>
              </ul>
              <Link className="text-link" to={`/e/${manifest.id}/verify`}>
                How verification works ↗
              </Link>
            </Panel>
          </aside>
        </div>
      )}
    </main>
  );
}
