import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router";
import { motion, useReducedMotion } from "motion/react";
import type { FormEvent } from "react";
import { api, ApiError, pinnedLogKey, publicBaseUrl } from "./api/client";
import { initialCredential } from "./credential";
import {
  Button,
  CopyField,
  Eyebrow,
  Field,
  Metric,
  Notice,
  PageTitle,
  Panel,
  SelectField,
  StatusPill
} from "./components";
import { cryptoClient } from "./crypto/client";
import type { CredentialRecord } from "./crypto/protocol";
import { useSession } from "./state";
import type { BallotManifest, BoardEntry, CastResponse, ElectionSummary, TokenKit } from "./model";
import { downloadText, formatDate, groupHex, selectionIsValid, toggleSelection } from "./utils";

const DEFAULT_ID = "garden-vote-2026";

function readableError(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.code === "verifier_key_mismatch") {
      return "The API verifier key does not match your pinned key. Verification and voting are paused.";
    }
    if (error.code === "network_unavailable")
      return "The ballot log is unreachable. Your data stays on this device.";
    if (error.status === 429)
      return "The ballot service is rate-limiting requests. Wait a moment before trying again.";
    if (error.status === 503)
      return "The transparency log is unavailable. Your sealed ballot is safe to retry.";
    return `${error.code.replaceAll("_", " ")} (${error.status})`;
  }
  return error instanceof Error ? error.message : "Something went wrong.";
}

function useElectionData(id: string | undefined) {
  const [summary, setSummary] = useState<ElectionSummary | null>(null);
  const [board, setBoard] = useState<BoardEntry[]>([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    if (id === undefined) return;
    try {
      const current = await api.summary(id);
      const pinned = pinnedLogKey(current.origin);
      if (pinned !== undefined && pinned !== current.verifierKey) {
        throw new ApiError(401, "verifier_key_mismatch");
      }
      setSummary(current);
      setError("");
      if (!current.logPending) {
        const c = current.counts;
        const entriesApprox =
          4 +
          c.trusteeCommits +
          c.trusteeShares +
          c.credentialChunks +
          c.casts +
          c.partialDecryptions;
        const [beginning, recent] = await Promise.all([
          api.board(id, 0, 200),
          api.board(id, Math.max(0, entriesApprox - 200), 200)
        ]);
        setBoard(
          [
            ...new Map([...beginning, ...recent].map((entry) => [entry.index, entry])).values()
          ].sort((left, right) => left.index - right.index)
        );
      } else {
        setBoard([]);
      }
    } catch (cause) {
      setError(readableError(cause));
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => void refresh(), 5000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  return { summary, board, error, loading, refresh };
}

function boardBodies(board: readonly BoardEntry[], kind: string): unknown[] {
  return board.filter((entry) => entry.kind === kind).map((entry) => entry.body);
}

function hasIndex(body: unknown, index: number): boolean {
  return (
    body !== null &&
    typeof body === "object" &&
    !Array.isArray(body) &&
    "index" in body &&
    body.index === index
  );
}

function labelStatus(status: string): string {
  return status.replaceAll("_", " ");
}

function HeroIllustration() {
  const reduce = useReducedMotion();
  return (
    <div className="hero-art" aria-label="An encrypted ballot moving into a public glass ledger">
      <div className="art-orbit orbit-one" />
      <div className="art-orbit orbit-two" />
      <motion.div
        className="ballot-card"
        initial={reduce ? false : { y: 10, rotate: -3 }}
        animate={reduce ? undefined : { y: [10, -5, 10], rotate: [-3, -1, -3] }}
        transition={{ duration: 5.6, repeat: Infinity, ease: "easeInOut" }}
      >
        <span className="card-corner">PRIVATE / 01</span>
        <span className="card-mark">✳</span>
        <span className="card-lines">
          <i />
          <i />
          <i />
        </span>
        <span className="card-seal">
          <span>SEALED</span>
          <b>✓</b>
        </span>
      </motion.div>
      <motion.div
        className="ledger-orb"
        animate={reduce ? undefined : { rotate: 360 }}
        transition={{ duration: 38, repeat: Infinity, ease: "linear" }}
      >
        <div className="orb-core">
          <span>PROOF</span>
          <b>01</b>
        </div>
        <i className="orb-node node-a" />
        <i className="orb-node node-b" />
        <i className="orb-node node-c" />
      </motion.div>
      <span className="art-label art-label-left">zero knowledge</span>
      <span className="art-label art-label-right">public record</span>
      <span className="art-pulse" />
    </div>
  );
}

function ScrambleText({ text, active }: { text: string; active: boolean }) {
  const reduce = useReducedMotion();
  const [display, setDisplay] = useState(text);
  useEffect(() => {
    if (!active || reduce) {
      setDisplay(text);
      return;
    }
    const alphabet = "·/░▒▓";
    let frame = 0;
    const timer = window.setInterval(() => {
      frame += 1;
      const settled = Math.floor((frame / 7) * text.length);
      setDisplay(
        text
          .split("")
          .map((character, index) =>
            index < settled || character === " "
              ? character
              : (alphabet[(index + frame) % alphabet.length] ?? "·")
          )
          .join("")
      );
      if (frame >= 7) {
        window.clearInterval(timer);
        setDisplay(text);
      }
    }, 35);
    return () => window.clearInterval(timer);
  }, [active, reduce, text]);
  return <span aria-label={text}>{display}</span>;
}

function CountUp({ value }: { value: number }) {
  const reduce = useReducedMotion();
  const [shown, setShown] = useState(reduce ? value : 0);
  useEffect(() => {
    if (reduce) {
      setShown(value);
      return;
    }
    let frame = 0;
    let animationFrame = 0;
    const update = () => {
      frame += 1;
      const progress = Math.min(1, frame / 36);
      setShown(Math.round(value * (1 - (1 - progress) ** 3)));
      if (progress < 1) animationFrame = window.requestAnimationFrame(update);
    };
    animationFrame = window.requestAnimationFrame(update);
    return () => window.cancelAnimationFrame(animationFrame);
  }, [reduce, value]);
  return <>{shown}</>;
}

export function HomePage() {
  return (
    <main className="home-page">
      <section className="hero-section">
        <div className="hero-copy">
          <Eyebrow>THE GLASS BALLOT / V1</Eyebrow>
          <h1 className="display hero-title">
            Count in private.
            <br />
            <span>Prove it in public.</span>
          </h1>
          <p className="hero-deck">
            A secret ballot should never ask you to trust a spreadsheet. Glass Ballot keeps every
            vote private — and makes the final count independently verifiable.
          </p>
          <div className="hero-actions">
            <Link to="/organize" className="button button-primary">
              Create an election <span aria-hidden="true">↗</span>
            </Link>
            <a className="text-link" href="#how-it-works">
              See how it works <span aria-hidden="true">↓</span>
            </a>
          </div>
          <div className="hero-proofline">
            <span className="proof-dot" />
            <span>Open protocol</span>
            <span className="proof-separator">/</span>
            <span>End-to-end verifiable</span>
            <span className="proof-separator">/</span>
            <span>No voter accounts</span>
          </div>
        </div>
        <HeroIllustration />
        <div className="hero-scroll" aria-hidden="true">
          <span /> SCROLL TO EXPLORE
        </div>
      </section>

      <section className="story-section" id="how-it-works">
        <div className="section-heading">
          <Eyebrow>FOUR MOVES. ONE PUBLIC RECORD.</Eyebrow>
          <h2 className="display">
            Privacy is the default.
            <br />
            <span>Proof is the point.</span>
          </h2>
        </div>
        <div className="story-grid">
          {[
            [
              "01",
              "Encrypt",
              "Your choice is encrypted on your device. The ballot never reveals how you voted."
            ],
            [
              "02",
              "Publish",
              "A receipt proves your sealed ballot joined the public, append-only ledger."
            ],
            [
              "03",
              "Tally",
              "Independent trustees combine encrypted totals. No single person can decrypt a vote."
            ],
            [
              "04",
              "Verify",
              "Anyone can replay the proofs and confirm the result from the published log."
            ]
          ].map(([number, title, copy]) => (
            <article className="story-card" key={number}>
              <span className="story-number mono">{number}</span>
              <span className="story-rule" />
              <h3 className="display">{title}</h3>
              <p>{copy}</p>
            </article>
          ))}
        </div>
      </section>

      <section className="security-section">
        <Panel className="security-panel">
          <div>
            <Eyebrow>BUILT TO BE CHECKED</Eyebrow>
            <h2 className="display">
              Trust the math.
              <br />
              Verify the rest.
            </h2>
            <p>Open specifications. A signed transparency log. An independent Python verifier.</p>
            <div className="security-links">
              <a href="https://github.com/Abhinavv-007/driped-proof/blob/main/spec/ballot.md">
                Read the ballot spec ↗
              </a>
              <a href="https://github.com/Abhinavv-007/driped-proof/tree/main/verifier-py">
                Verify with Python ↗
              </a>
            </div>
          </div>
          <div className="security-seal" aria-hidden="true">
            <div className="seal-ring">
              <span>
                GLASS
                <br />
                BALLOT
              </span>
              <b>✓</b>
            </div>
            <span className="seal-caption mono">PUBLICLY VERIFIABLE / 2026</span>
          </div>
        </Panel>
      </section>
    </main>
  );
}

interface QuestionDraft {
  id: string;
  title: string;
  min: number;
  max: number;
  options: Array<{ id: string; label: string }>;
}

function toLocalInput(date: Date): string {
  const offset = date.getTimezoneOffset() * 60_000;
  return new Date(date.getTime() - offset).toISOString().slice(0, 16);
}

function fileName(base: string, id: string): string {
  return `${base}-${id}.json`;
}

function TokenPanel({
  kit,
  id,
  onCopy
}: {
  kit: TokenKit;
  id: string;
  onCopy(value: string): void;
}) {
  return (
    <Panel className="token-panel">
      <div className="token-panel-header">
        <div>
          <Eyebrow>ONE-TIME ACCESS KIT</Eyebrow>
          <h2 className="display">{id}</h2>
        </div>
        <StatusPill tone="warning">Keep this safe</StatusPill>
      </div>
      <p>
        These keys are shown once. Save the kit before continuing; they are never stored in your
        browser.
      </p>
      <CopyField label="ORGANIZER" value={kit.organizerToken} onCopy={onCopy} />
      <div className="trustee-token-list">
        {kit.trusteeTokens.map((token, index) => (
          <CopyField
            key={index}
            label={`TRUSTEE ${String(index + 1).padStart(2, "0")}`}
            value={token}
            onCopy={onCopy}
          />
        ))}
      </div>
      <CopyField label="CREDENTIAL UPLOAD" value={kit.credentialToken} onCopy={onCopy} />
    </Panel>
  );
}

export function OrganizerPage() {
  const { setTokenKit } = useSession();
  const now = useMemo(() => Date.now(), []);
  const [step, setStep] = useState(1);
  const [id, setId] = useState(DEFAULT_ID);
  const [title, setTitle] = useState("Community Assembly");
  const [org, setOrg] = useState("");
  const [voters, setVoters] = useState("25");
  const [trusteeN, setTrusteeN] = useState("3");
  const [trusteeK, setTrusteeK] = useState("2");
  const [opens, setOpens] = useState(() => toLocalInput(new Date(now + 10 * 60_000)));
  const [closes, setCloses] = useState(() => toLocalInput(new Date(now + 24 * 60 * 60_000)));
  const [questions, setQuestions] = useState<QuestionDraft[]>([
    {
      id: "chair",
      title: "Who should lead the next chapter?",
      min: 1,
      max: 1,
      options: [
        { id: "option-a", label: "Avery Chen" },
        { id: "option-b", label: "Jordan Ellis" },
        { id: "option-c", label: "Sam Rivera" }
      ]
    }
  ]);
  const [manifest, setManifest] = useState<BallotManifest | null>(null);
  const [kit, setKit] = useState<TokenKit | null>(null);
  const [credentials, setCredentials] = useState<CredentialRecord[]>([]);
  const [uploaded, setUploaded] = useState(0);
  const [csvSaved, setCsvSaved] = useState(false);
  const [keysSaved, setKeysSaved] = useState(false);
  const [pending, setPending] = useState(false);
  const [opened, setOpened] = useState(false);
  const [closed, setClosed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [validationError, setValidationError] = useState("");
  const [notice, setNotice] = useState("");
  const manifestDraft = useMemo<BallotManifest>(
    () => ({
      v: 1,
      id: id.trim(),
      title: title.trim(),
      org: org.trim(),
      questions: questions.map((question) => ({
        ...question,
        options: question.options.map((option) => ({ ...option, label: option.label.trim() }))
      })),
      opens: Math.floor(new Date(opens).getTime() / 1000),
      closes: Math.floor(new Date(closes).getTime() / 1000),
      trustees: { n: Number(trusteeN), k: Number(trusteeK) },
      trusteeNames: Array.from({ length: Number(trusteeN) }, (_, i) => `Trustee ${i + 1}`),
      voters: Number(voters),
      clientBundleHash: import.meta.env.VITE_CLIENT_BUNDLE_HASH
    }),
    [closes, id, opens, org, questions, title, trusteeK, trusteeN, voters]
  );

  useEffect(() => {
    if (step !== 1) return;
    let active = true;
    const timer = window.setTimeout(() => {
      void cryptoClient.call("manifest.validate", { manifest: manifestDraft }).then(
        () => {
          if (active) setValidationError("");
        },
        (cause: unknown) => {
          if (active) setValidationError(readableError(cause));
        }
      );
    }, 250);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [manifestDraft, step]);

  const updateQuestion = (index: number, next: QuestionDraft) => {
    setQuestions((current) => current.map((question, i) => (i === index ? next : question)));
  };

  const onCopy = async (value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setNotice("Copied to clipboard.");
    } catch {
      setNotice("Clipboard unavailable. Select and copy the value manually.");
    }
  };

  const create = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const manifestValue = manifestDraft;
      await cryptoClient.call("manifest.validate", { manifest: manifestValue });
      const created = await api.createElection(manifestValue);
      setManifest(manifestValue);
      setKit(created.tokens);
      setTokenKit(created.tokens);
      setPending(created.pending);
      setStep(2);
    } catch (cause) {
      setError(readableError(cause));
    } finally {
      setBusy(false);
    }
  };

  const checkPublication = useCallback(async () => {
    if (manifest === null || !pending) return;
    try {
      const current = await api.summary(manifest.id);
      if (current.logPending === false) {
        setPending(false);
        setNotice("Election manifest is now published.");
      }
    } catch {
      setNotice("Publication is still being reconciled. Checking again shortly.");
    }
  }, [manifest, pending]);

  useEffect(() => {
    if (!pending) return;
    const timer = window.setInterval(() => void checkPublication(), 2500);
    return () => window.clearInterval(timer);
  }, [checkPublication, pending]);

  const generateCredentials = async () => {
    if (manifest === null) return;
    setBusy(true);
    setError("");
    try {
      const result = await cryptoClient.call("credentials.generate", { count: manifest.voters });
      setCredentials(result);
      setUploaded(0);
    } catch (cause) {
      setError(readableError(cause));
    } finally {
      setBusy(false);
    }
  };

  const saveVoterCsv = () => {
    if (manifest === null) return;
    const base = publicBaseUrl().replace(/\/+$/, "");
    const rows = [
      ["voter", "credential", "private_link"].map((value) => `"${value}"`).join(","),
      ...credentials.map((credential, index) =>
        [
          String(index + 1),
          credential.publicKey,
          `${base}/e/${manifest.id}/vote#c=${credential.secret}`
        ]
          .map((value) => `"${value.replace(/"/g, '""')}"`)
          .join(",")
      )
    ];
    downloadText(`voters-${manifest.id}.csv`, rows.join("\r\n"), "text/csv");
    setCsvSaved(true);
  };

  const uploadCredentials = async () => {
    if (manifest === null || kit === null || credentials.length === 0) return;
    const chunkSize = 1000;
    const chunks = Array.from({ length: Math.ceil(credentials.length / chunkSize) }, (_, index) =>
      credentials
        .slice(index * chunkSize, (index + 1) * chunkSize)
        .map((credential) => credential.publicKey)
    );
    setBusy(true);
    setError("");
    try {
      for (let chunk = uploaded; chunk < chunks.length; chunk += 1) {
        const keys = chunks[chunk];
        if (keys === undefined || keys.length === 0) continue;
        await api.credentials(manifest.id, kit.credentialToken, { chunk, of: chunks.length, keys });
        setUploaded(chunk + 1);
      }
      setNotice("Every public credential is on the log.");
    } catch (cause) {
      setError(readableError(cause));
    } finally {
      setBusy(false);
    }
  };

  const openElection = async () => {
    if (manifest === null || kit === null) return;
    setBusy(true);
    setError("");
    try {
      await api.open(manifest.id, kit.organizerToken, { election: manifest.id });
      setOpened(true);
      setStep(4);
    } catch (cause) {
      setError(readableError(cause));
    } finally {
      setBusy(false);
    }
  };

  const closeElection = async () => {
    if (manifest === null || kit === null) return;
    setBusy(true);
    setError("");
    try {
      await api.close(manifest.id, kit.organizerToken, {
        election: manifest.id,
        force: true
      });
      setClosed(true);
      setNotice("The election is closed. Trustees can publish partial decryptions.");
    } catch (cause) {
      setError(readableError(cause));
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="content-page organizer-page">
      <div className="content-topline">
        <Eyebrow>ORGANIZER STUDIO / 01</Eyebrow>
        <span className="mono">PRIVATE SETUP · PUBLIC PROOF</span>
      </div>
      <PageTitle eyebrow="START WITH THE RULES" title="Shape the election.">
        Every detail becomes part of the public manifest. Take a moment to make the rules precise.
      </PageTitle>
      <div className="wizard-steps" aria-label={`Step ${step} of 4`}>
        {["Manifest", "Access kit", "Voters", "Open"].map((label, index) => (
          <div
            className={
              step === index + 1
                ? "wizard-step current"
                : step > index + 1
                  ? "wizard-step done"
                  : "wizard-step"
            }
            key={label}
          >
            <span>{String(index + 1).padStart(2, "0")}</span>
            {label}
          </div>
        ))}
      </div>
      {error && (
        <Notice tone="danger" title="Could not continue">
          {error}
        </Notice>
      )}
      {notice && (
        <p className="inline-note" role="status">
          {notice}
        </p>
      )}

      {step === 1 && (
        <form className="organizer-layout" onSubmit={(event) => void create(event)}>
          <div className="organizer-main">
            <Panel>
              <div className="panel-heading">
                <Eyebrow>01 / THE BALLOT</Eyebrow>
                <h2 className="display">Give it a name.</h2>
              </div>
              <div className="form-grid">
                <Field
                  label="Election ID"
                  value={id}
                  onChange={(event) => setId(event.target.value)}
                  required
                  minLength={8}
                  maxLength={63}
                  pattern="[a-z0-9][a-z0-9\-]{7,62}"
                  hint="8–63 lowercase letters, numbers, and hyphens."
                  data-testid="election-id"
                />
                <Field
                  label="Election title"
                  value={title}
                  onChange={(event) => setTitle(event.target.value)}
                  required
                  maxLength={200}
                />
                <Field
                  label="Organization (optional)"
                  value={org}
                  onChange={(event) => setOrg(event.target.value)}
                  maxLength={200}
                />
              </div>
              {questions.map((question, questionIndex) => (
                <div className="question-editor" key={questionIndex}>
                  <div className="question-editor-heading">
                    <span className="mono">
                      QUESTION {String(questionIndex + 1).padStart(2, "0")}
                    </span>
                    {questions.length > 1 && (
                      <Button
                        variant="quiet"
                        onClick={() =>
                          setQuestions((current) => current.filter((_, i) => i !== questionIndex))
                        }
                      >
                        Remove
                      </Button>
                    )}
                  </div>
                  <div className="form-grid">
                    <Field
                      label="Question ID"
                      value={question.id}
                      onChange={(event) =>
                        updateQuestion(questionIndex, { ...question, id: event.target.value })
                      }
                      required
                      maxLength={32}
                      pattern="[A-Za-z0-9_\-]{1,32}"
                    />
                    <Field
                      label="Prompt"
                      value={question.title}
                      onChange={(event) =>
                        updateQuestion(questionIndex, { ...question, title: event.target.value })
                      }
                      required
                    />
                    <Field
                      label="Minimum choices"
                      type="number"
                      min={0}
                      max={question.options.length}
                      value={question.min}
                      onChange={(event) =>
                        updateQuestion(questionIndex, {
                          ...question,
                          min: Number(event.target.value)
                        })
                      }
                    />
                    <Field
                      label="Maximum choices"
                      type="number"
                      min={0}
                      max={question.options.length}
                      value={question.max}
                      onChange={(event) =>
                        updateQuestion(questionIndex, {
                          ...question,
                          max: Number(event.target.value)
                        })
                      }
                    />
                  </div>
                  <div className="option-editor-list">
                    {question.options.map((option, optionIndex) => (
                      <div className="option-editor" key={optionIndex}>
                        <span className="option-index mono">
                          {String(optionIndex + 1).padStart(2, "0")}
                        </span>
                        <Field
                          label="Option ID"
                          value={option.id}
                          onChange={(event) =>
                            updateQuestion(questionIndex, {
                              ...question,
                              options: question.options.map((item, i) =>
                                i === optionIndex ? { ...item, id: event.target.value } : item
                              )
                            })
                          }
                          required
                          maxLength={32}
                          pattern="[A-Za-z0-9_\-]{1,32}"
                        />
                        <Field
                          label="Option label"
                          value={option.label}
                          onChange={(event) =>
                            updateQuestion(questionIndex, {
                              ...question,
                              options: question.options.map((item, i) =>
                                i === optionIndex ? { ...item, label: event.target.value } : item
                              )
                            })
                          }
                          required
                        />
                        {question.options.length > 2 && (
                          <button
                            className="remove-option"
                            type="button"
                            aria-label={`Remove option ${optionIndex + 1}`}
                            onClick={() =>
                              updateQuestion(questionIndex, {
                                ...question,
                                options: question.options.filter((_, i) => i !== optionIndex)
                              })
                            }
                          >
                            ×
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                  {question.options.length < 50 && (
                    <Button
                      variant="quiet"
                      onClick={() =>
                        updateQuestion(questionIndex, {
                          ...question,
                          options: [
                            ...question.options,
                            { id: `option-${question.options.length + 1}`, label: "" }
                          ]
                        })
                      }
                    >
                      + Add option
                    </Button>
                  )}
                </div>
              ))}
              {questions.length < 20 && (
                <Button
                  variant="secondary"
                  onClick={() =>
                    setQuestions((current) => [
                      ...current,
                      {
                        id: `question-${current.length + 1}`,
                        title: "",
                        min: 1,
                        max: 1,
                        options: [
                          { id: "option-a", label: "" },
                          { id: "option-b", label: "" }
                        ]
                      }
                    ])
                  }
                >
                  + Add a question
                </Button>
              )}
            </Panel>
            <Panel>
              <div className="panel-heading">
                <Eyebrow>02 / THE WINDOW</Eyebrow>
                <h2 className="display">Set the moment.</h2>
              </div>
              <div className="form-grid">
                <Field
                  label="Opens"
                  type="datetime-local"
                  value={opens}
                  onChange={(event) => setOpens(event.target.value)}
                  required
                />
                <Field
                  label="Closes"
                  type="datetime-local"
                  value={closes}
                  onChange={(event) => setCloses(event.target.value)}
                  required
                />
                <Field
                  label="Voters"
                  type="number"
                  min={1}
                  value={voters}
                  onChange={(event) => setVoters(event.target.value)}
                  required
                />
                <div className="form-grid nested-fields">
                  <Field
                    label="Trustees (n)"
                    type="number"
                    min={1}
                    max={7}
                    value={trusteeN}
                    onChange={(event) => setTrusteeN(event.target.value)}
                    required
                  />
                  <Field
                    label="Threshold (k)"
                    type="number"
                    min={1}
                    max={7}
                    value={trusteeK}
                    onChange={(event) => setTrusteeK(event.target.value)}
                    required
                  />
                </div>
              </div>
              <p className="field-footnote">
                <span className="proof-dot" /> A k-of-n trustee threshold means no single trustee
                can see a vote.
              </p>
            </Panel>
          </div>
          <aside className="organizer-sidebar">
            <Panel className="sticky-panel">
              <Eyebrow>YOUR MANIFEST</Eyebrow>
              <h3 className="display">Rules made visible.</h3>
              <p>
                Questions, dates, trustee threshold and voter count are sealed into the election
                before anyone votes.
              </p>
              <div className="sidebar-rule" />
              <div className="sidebar-preview">
                <span>QUESTIONS</span>
                <b>{questions.length}</b>
              </div>
              <div className="sidebar-preview">
                <span>VOTERS</span>
                <b>{Number(voters) || "—"}</b>
              </div>
              <div className="sidebar-preview">
                <span>TRUSTEES</span>
                <b>
                  {trusteeK} of {trusteeN}
                </b>
              </div>
              <Button type="submit" className="full-button" disabled={busy}>
                {busy ? "Validating…" : "Validate & create"} <span aria-hidden="true">→</span>
              </Button>
              <p
                className={validationError ? "validation-status invalid" : "validation-status"}
                role="status"
              >
                {validationError || "Manifest and maximum proof sizes are being checked locally."}
              </p>
              <small>Validation runs locally before the manifest is published.</small>
            </Panel>
          </aside>
        </form>
      )}

      {step === 2 && manifest && kit && (
        <div className="wizard-content">
          {pending && (
            <Notice tone="warning" title="Publication pending">
              Your election is reserved. The original access kit is safe; the manifest will
              reconcile automatically.
            </Notice>
          )}
          <TokenPanel kit={kit} id={manifest.id} onCopy={(value) => void onCopy(value)} />
          <div className="token-actions">
            <Button
              variant="secondary"
              onClick={() =>
                downloadText(
                  fileName("organizer-kit", manifest.id),
                  JSON.stringify({ election: manifest.id, ...kit }, null, 2),
                  "application/json"
                )
              }
            >
              Download access kit
            </Button>
            <Button variant="quiet" onClick={() => void checkPublication()} disabled={!pending}>
              Check publication
            </Button>
          </div>
          <label className="saved-check">
            <input
              type="checkbox"
              checked={keysSaved}
              onChange={(event) => setKeysSaved(event.target.checked)}
            />
            <span>I saved the access kit somewhere secure.</span>
          </label>
          <div className="wizard-footer">
            <Button variant="quiet" onClick={() => setStep(1)}>
              ← Edit manifest
            </Button>
            <Button onClick={() => setStep(3)} disabled={!keysSaved}>
              Continue to voters <span aria-hidden="true">→</span>
            </Button>
          </div>
        </div>
      )}

      {step === 3 && manifest && kit && (
        <div className="wizard-content">
          <Panel className="credential-panel">
            <div className="panel-heading">
              <Eyebrow>03 / PRIVATE CREDENTIALS</Eyebrow>
              <h2 className="display">Invite without accounts.</h2>
            </div>
            <p>
              Credential secrets are generated locally in the cryptographic worker. Only sorted
              public keys are uploaded to the log.
            </p>
            <div className="credential-stats">
              <Metric
                label="VOTER KEYS"
                value={credentials.length || manifest.voters}
                note="generated on this device"
              />
              <Metric
                label="UPLOADED"
                value={`${uploaded} / ${Math.ceil(manifest.voters / 1000)}`}
                note="chunks, maximum 1,000"
              />
              <Metric label="SECRET LINKS" value="CSV" note="download once, share privately" />
            </div>
            <div className="button-row">
              <Button
                variant="secondary"
                onClick={() => void generateCredentials()}
                disabled={busy || credentials.length > 0}
              >
                {busy
                  ? "Generating locally…"
                  : credentials.length > 0
                    ? "Credentials generated"
                    : "Generate voter keys"}
              </Button>
              <Button
                variant="secondary"
                onClick={saveVoterCsv}
                disabled={credentials.length === 0}
              >
                Download voters.csv
              </Button>
              <Button
                onClick={() => void uploadCredentials()}
                disabled={
                  !csvSaved ||
                  credentials.length === 0 ||
                  busy ||
                  uploaded === Math.ceil(manifest.voters / 1000)
                }
              >
                {busy
                  ? `Uploading ${uploaded}…`
                  : uploaded
                    ? "Resume upload"
                    : "Upload public keys"}
              </Button>
            </div>
            {!csvSaved && credentials.length > 0 && (
              <Notice tone="warning">
                Download the private voter CSV before uploading public keys.
              </Notice>
            )}
            {uploaded > 0 && (
              <div
                className="progress-track"
                role="progressbar"
                aria-valuenow={uploaded}
                aria-valuemin={0}
                aria-valuemax={Math.ceil(manifest.voters / 1000)}
              >
                <span
                  style={{ width: `${(uploaded / Math.ceil(manifest.voters / 1000)) * 100}%` }}
                />
              </div>
            )}
          </Panel>
          <div className="wizard-footer">
            <Button variant="quiet" onClick={() => setStep(2)}>
              ← Access kit
            </Button>
            <Button
              onClick={() => setStep(4)}
              disabled={uploaded !== Math.ceil(manifest.voters / 1000)}
            >
              Prepare to open <span aria-hidden="true">→</span>
            </Button>
          </div>
        </div>
      )}

      {step === 4 && manifest && kit && (
        <div className="wizard-content">
          <Panel className="open-panel">
            <div className="open-status-mark">
              <span>✓</span>
            </div>
            <Eyebrow>READY WHEN YOU ARE</Eyebrow>
            <h2 className="display">
              All rules are public.
              <br />
              The count is still sealed.
            </h2>
            <p>
              Open the booth when the election window begins. Trustees can now finish the key
              ceremony and confirm their shares.
            </p>
            <div className="timeline-row">
              <span>Opens</span>
              <strong>{formatDate(manifest.opens)}</strong>
            </div>
            <div className="timeline-row">
              <span>Closes</span>
              <strong>{formatDate(manifest.closes)}</strong>
            </div>
            {closed ? (
              <Notice tone="success">
                Election closed. Results are being prepared by trustees.
              </Notice>
            ) : opened ? (
              <Button onClick={() => void closeElection()} disabled={busy}>
                {busy ? "Closing…" : "Force close election"}
              </Button>
            ) : (
              <Button onClick={() => void openElection()} disabled={busy || pending}>
                {busy ? "Opening…" : "Open election"}
              </Button>
            )}
            <Link to={`/e/${manifest.id}`} className="text-link">
              View public election page ↗
            </Link>
          </Panel>
        </div>
      )}
    </main>
  );
}

export function TrusteePage() {
  const { id = "" } = useParams();
  const { summary, board, error, loading, refresh } = useElectionData(id);
  const [index, setIndex] = useState("1");
  const [token, setToken] = useState(() => sessionStorage.getItem(`trustee:${id}`) ?? "");
  const [tokenDraft, setTokenDraft] = useState("");
  const [handle, setHandle] = useState("");
  const [commit, setCommit] = useState<unknown>(null);
  const [passphrase, setPassphrase] = useState("");
  const [backupDownloaded, setBackupDownloaded] = useState(false);
  const [backupSaved, setBackupSaved] = useState(false);
  const [finalBackupDownloaded, setFinalBackupDownloaded] = useState(false);
  const [backupFile, setBackupFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [actionError, setActionError] = useState("");

  const chosenIndex = Number(index);
  const currentCommit = board.find(
    (entry) => entry.kind === "ballot.trustee-commit" && hasIndex(entry.body, chosenIndex)
  );
  const currentShares = board.filter((entry) => entry.kind === "ballot.trustee-shares");
  const commitBodies = boardBodies(board, "ballot.trustee-commit");
  const passphraseScore =
    Number(passphrase.length >= 12) +
    Number(/[A-Z]/.test(passphrase) && /[a-z]/.test(passphrase)) +
    Number(/\d/.test(passphrase)) +
    Number(/[^A-Za-z0-9]/.test(passphrase));
  const phase = summary?.status ?? "loading";
  const canPublishShares =
    summary !== null &&
    summary.counts.trusteeCommits === summary.manifest.trustees.n &&
    summary.counts.trusteeShares < summary.manifest.trustees.n;
  const login = () => {
    const value = tokenDraft.trim();
    if (!/^[A-Za-z0-9_-]{43}$/.test(value)) {
      setActionError("Trustee token must be the 43-character value from the access kit.");
      return;
    }
    sessionStorage.setItem(`trustee:${id}`, value);
    setToken(value);
    setActionError("");
  };

  const createTrusteeKey = async () => {
    if (summary === null) return;
    setBusy(true);
    setActionError("");
    try {
      const created = await cryptoClient.call("trustee.create", {
        manifest: summary.manifest,
        index: chosenIndex
      });
      setHandle(created.handle);
      setCommit(created.commit);
      setNotice("Trustee key material generated locally.");
    } catch (cause) {
      setActionError(readableError(cause));
    } finally {
      setBusy(false);
    }
  };

  const downloadBackup = async (final = false) => {
    if (handle === "" || passphrase.length < 12 || summary === null) return;
    setBusy(true);
    setActionError("");
    try {
      const encrypted = await cryptoClient.call("trustee.backup", { handle, passphrase });
      downloadText(
        `glass-ballot-trustee-${id}-${chosenIndex}${final ? "-final" : ""}.json`,
        JSON.stringify(encrypted, null, 2),
        "application/json"
      );
      if (final) setFinalBackupDownloaded(true);
      else setBackupDownloaded(true);
      setNotice(
        final
          ? "Final share backup downloaded. Keep it with the first backup."
          : "Encrypted backup downloaded. Save it before publishing your commitment."
      );
    } catch (cause) {
      setActionError(readableError(cause));
    } finally {
      setBusy(false);
    }
  };

  const publishCommit = async () => {
    if (summary === null || token === "" || handle === "" || commit === null) return;
    setBusy(true);
    setActionError("");
    try {
      await api.trusteeCommit(id, token, commit);
      setNotice("Commitment published. Its proof is now part of the public log.");
      await refresh();
    } catch (cause) {
      setActionError(readableError(cause));
    } finally {
      setBusy(false);
    }
  };

  const publishShares = async () => {
    if (summary === null || token === "" || handle === "") return;
    setBusy(true);
    setActionError("");
    try {
      const shares = await cryptoClient.call("trustee.shares", {
        handle,
        manifest: summary.manifest,
        commits: commitBodies
      });
      await api.trusteeShares(id, token, shares);
      setNotice("Encrypted trustee shares published.");
      await refresh();
    } catch (cause) {
      setActionError(readableError(cause));
    } finally {
      setBusy(false);
    }
  };

  const restoreBackup = async (requireFinal = false) => {
    if (summary === null || backupFile === null || passphrase.length < 12) return;
    setBusy(true);
    setActionError("");
    try {
      const parsed: unknown = JSON.parse(await backupFile.text());
      const restored = await cryptoClient.call("trustee.restore", {
        encrypted: parsed,
        passphrase,
        manifest: summary.manifest,
        index: chosenIndex,
        commits: requireFinal ? commitBodies : [],
        requireFinal
      });
      setHandle(restored.handle);
      setCommit(restored.commit);
      setNotice("Encrypted trustee backup restored in the worker.");
    } catch (cause) {
      setActionError(readableError(cause));
    } finally {
      setBusy(false);
    }
  };

  const verifyShares = async () => {
    if (summary === null || handle === "") return;
    setBusy(true);
    setActionError("");
    try {
      await cryptoClient.call("trustee.finishShares", {
        handle,
        manifest: summary.manifest,
        commits: commitBodies,
        shares: currentShares.map((entry) => entry.body)
      });
      await downloadBackup(true);
      setNotice(
        "Every encrypted share verified. Download the updated backup with your final share."
      );
    } catch (cause) {
      setActionError(readableError(cause));
    } finally {
      setBusy(false);
    }
  };

  const partialDecrypt = async () => {
    if (summary === null || handle === "" || token === "") return;
    setBusy(true);
    setActionError("");
    try {
      const aggregates = await api.aggregates(id);
      const body = await cryptoClient.call("trustee.partial", {
        handle,
        manifest: summary.manifest,
        commits: commitBodies,
        aggregates
      });
      await api.partialDecrypt(id, token, body);
      setNotice("Partial decryption published. The count is now publicly checkable.");
      await refresh();
    } catch (cause) {
      setActionError(readableError(cause));
    } finally {
      setBusy(false);
    }
  };

  if (loading && summary === null) {
    return (
      <main className="content-page">
        <PageTitle eyebrow="TRUSTEE CONSOLE" title="Loading election…" />
      </main>
    );
  }
  if (summary === null) {
    return (
      <main className="content-page">
        <PageTitle eyebrow="TRUSTEE CONSOLE" title="Election unavailable." />
        <Notice tone="danger">{error || "Unknown election."}</Notice>
      </main>
    );
  }

  return (
    <main className="content-page trustee-page">
      <div className="content-topline">
        <Eyebrow>TRUSTEE CONSOLE / {id}</Eyebrow>
        <StatusPill tone={phase === "open" ? "success" : "neutral"}>
          {labelStatus(phase)}
        </StatusPill>
      </div>
      <PageTitle
        eyebrow={`${summary.manifest.trustees.k} OF ${summary.manifest.trustees.n} TRUSTEES`}
        title="The key is shared."
      >
        {summary.manifest.title} · trustee work stays on this device.
      </PageTitle>
      {error && <Notice tone="danger">{error}</Notice>}
      {actionError && (
        <Notice tone="danger" title="Could not continue">
          {actionError}
        </Notice>
      )}
      {notice && (
        <p className="inline-note" role="status">
          {notice}
        </p>
      )}
      {token === "" ? (
        <Panel className="trustee-login">
          <Eyebrow>PRIVATE ACCESS</Eyebrow>
          <h2 className="display">Enter your trustee key.</h2>
          <p>Paste the trustee token from the one-time organizer kit. It stays in this tab only.</p>
          <div className="form-grid">
            <SelectField
              label="Trustee seat"
              value={index}
              onChange={(event) => setIndex(event.target.value)}
            >
              {summary.manifest.trusteeNames.map((name, idx) => (
                <option value={idx + 1} key={idx}>
                  {String(idx + 1).padStart(2, "0")} · {name}
                </option>
              ))}
            </SelectField>
            <Field
              label="Trustee token"
              type="password"
              value={tokenDraft}
              onChange={(event) => setTokenDraft(event.target.value)}
              autoComplete="off"
            />
          </div>
          <Button onClick={login}>
            Open trustee console <span aria-hidden="true">→</span>
          </Button>
        </Panel>
      ) : (
        <div className="trustee-grid">
          <Panel>
            <div className="panel-heading">
              <Eyebrow>YOUR SEAT</Eyebrow>
              <h2 className="display">
                {String(chosenIndex).padStart(2, "0")} /{" "}
                {summary.manifest.trusteeNames[chosenIndex - 1]}
              </h2>
            </div>
            <div className="trustee-progress">
              <div>
                <span>Key commitments</span>
                <b>
                  {summary.counts.trusteeCommits}/{summary.manifest.trustees.n}
                </b>
              </div>
              <div>
                <span>Encrypted shares</span>
                <b>
                  {summary.counts.trusteeShares}/{summary.manifest.trustees.n}
                </b>
              </div>
              <div>
                <span>Partial decryptions</span>
                <b>
                  {summary.counts.partialDecryptions}/{summary.manifest.trustees.k} needed
                </b>
              </div>
            </div>
            <label className="field">
              <span>Encrypted backup passphrase · at least 12 characters</span>
              <input
                type="password"
                value={passphrase}
                onChange={(event) => {
                  setPassphrase(event.target.value);
                  setBackupDownloaded(false);
                  setBackupSaved(false);
                }}
                autoComplete="new-password"
              />
              <span
                className="strength-meter"
                data-strength={passphraseScore}
                aria-label={`Passphrase strength ${passphraseScore} of 4`}
              >
                {[0, 1, 2, 3].map((part) => (
                  <i className={passphraseScore > part ? "filled" : ""} key={part} />
                ))}
              </span>
            </label>
            {currentCommit !== undefined ? (
              <Notice tone="success">Your commitment is on the log.</Notice>
            ) : handle === "" ? (
              <Button onClick={() => void createTrusteeKey()} disabled={busy}>
                Generate key material locally
              </Button>
            ) : (
              <div className="backup-flow">
                <div className="button-row">
                  <Button
                    variant="secondary"
                    onClick={() => void downloadBackup()}
                    disabled={busy || passphrase.length < 12}
                  >
                    Download encrypted backup
                  </Button>
                  <label className="saved-check">
                    <input
                      type="checkbox"
                      checked={backupSaved}
                      onChange={(event) => setBackupSaved(event.target.checked)}
                      disabled={!backupDownloaded}
                    />
                    <span>I saved this backup.</span>
                  </label>
                </div>
                <Button onClick={() => void publishCommit()} disabled={busy || !backupSaved}>
                  Publish my commitment
                </Button>
              </div>
            )}
            {handle === "" && (
              <div className="restore-inline">
                <span className="muted-label">Already created a key?</span>
                <Field
                  label="Encrypted backup file"
                  type="file"
                  accept="application/json,.json"
                  onChange={(event) => setBackupFile(event.target.files?.[0] ?? null)}
                />
                <Button
                  variant="quiet"
                  onClick={() => void restoreBackup()}
                  disabled={busy || backupFile === null || passphrase.length < 12}
                >
                  Restore backup
                </Button>
              </div>
            )}
            {canPublishShares && handle !== "" && (
              <Button className="wide-space" onClick={() => void publishShares()} disabled={busy}>
                Publish encrypted shares
              </Button>
            )}
            {summary.counts.trusteeShares === summary.manifest.trustees.n && handle !== "" && (
              <div className="final-backup">
                <Notice tone="success">
                  All trustee shares are published. Verify your incoming shares before the election
                  opens.
                </Notice>
                <Button variant="secondary" onClick={() => void verifyShares()} disabled={busy}>
                  Verify shares & download final backup
                </Button>
                {finalBackupDownloaded && (
                  <label className="saved-check">
                    <input type="checkbox" checked={finalBackupDownloaded} readOnly />
                    <span>Final share backup saved.</span>
                  </label>
                )}
              </div>
            )}
            {(phase === "closed" || phase === "complete") && (
              <div className="partial-flow">
                <Eyebrow>AFTER CLOSE</Eyebrow>
                <Field
                  label="Restore final encrypted backup"
                  type="file"
                  accept="application/json,.json"
                  onChange={(event) => setBackupFile(event.target.files?.[0] ?? null)}
                />
                <Button
                  variant="secondary"
                  onClick={() => void restoreBackup(true)}
                  disabled={busy || backupFile === null || passphrase.length < 12}
                >
                  Restore final backup
                </Button>
                <Button onClick={() => void partialDecrypt()} disabled={busy || handle === ""}>
                  Publish partial decryption
                </Button>
              </div>
            )}
          </Panel>
          <Panel className="trustee-side-panel">
            <Eyebrow>PUBLIC CEREMONY</Eyebrow>
            <h3 className="display">A distributed key.</h3>
            <p>
              Each trustee contributes one verified commitment. Encrypted shares are exchanged only
              with their intended recipient.
            </p>
            <div className="ceremony-visual">
              {summary.manifest.trusteeNames.map((name, idx) => (
                <div
                  className={idx + 1 === chosenIndex ? "ceremony-node active" : "ceremony-node"}
                  key={name}
                >
                  <span>{String(idx + 1).padStart(2, "0")}</span>
                  <b>{name}</b>
                  <i />
                </div>
              ))}
            </div>
            <p className="tiny-note">Your private polynomial never leaves this browser worker.</p>
            <Link className="text-link" to={`/e/${id}`}>
              Public election page ↗
            </Link>
          </Panel>
        </div>
      )}
    </main>
  );
}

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

interface SealedBallot {
  ballot: unknown;
  reveal: Array<{ q: string; choices: Array<{ o: string; randomness: string; value: number }> }>;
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
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const reduce = useReducedMotion();

  const commits = useMemo(() => boardBodies(board, "ballot.trustee-commit"), [board]);
  const allSelected =
    summary !== null &&
    summary.manifest.questions.every((question) =>
      selectionIsValid(question, selection[question.id] ?? [])
    );

  const sealBallot = async (prev?: string) => {
    if (summary === null || credential === null || credential === "") return null;
    setWorking(true);
    setError("");
    setAudit(false);
    try {
      const publicKey = await cryptoClient.call("credential.publicKey", { secret: credential });
      const expectedPrev = prev ?? (await api.lastTracker(id, publicKey)).lastTracker;
      const created = await cryptoClient.call(
        "ballot.create",
        {
          manifest: summary.manifest,
          commits,
          credentialSecret: credential,
          selection,
          prev: expectedPrev
        },
        (event) => {
          setProgress({ completed: event.completed, total: event.total, option: event.option });
        }
      );
      setSealed(created);
      setNotice("Fresh encryption complete. Choose cast or challenge this ballot.");
      return created;
    } catch (cause) {
      setError(readableError(cause));
      return null;
    } finally {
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
      const verified = await cryptoClient.call("ballot.verifyReveal", {
        manifest: summary.manifest,
        commits,
        ballot: sealed.ballot,
        reveal: sealed.reveal
      });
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
                  JSON.stringify(castReceipt.receipt, null, 2),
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
                                aria-pressed={checked}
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
                                  <ScrambleText text={option.label} active={checked} />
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
                            setNotice("Challenge discarded. Seal a fresh ballot to cast.");
                          }}
                        >
                          Discard challenge & reseal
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

export function VerifyPage() {
  const { id = "" } = useParams();
  const { summary, error: electionError, loading } = useElectionData(id);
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

  const verifyTracker = async () => {
    if (summary === null || tracker.trim() === "") return;
    setTrackerState("working");
    setTrackerError("");
    try {
      const found = await api.ballotReceipt(id, tracker.trim());
      const entries = await api.board(id, found.index, 1);
      const entry = entries[0];
      if (entry === undefined || entry.index !== found.index || entry.kind !== "ballot.cast") {
        throw new Error("The tracker is not attached to a cast entry at the receipt index.");
      }
      const result = await cryptoClient.call("tracker.verify", {
        tracker: tracker.trim(),
        ballot: entry.body,
        receipt: found.receipt,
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

function resultValue(results: unknown, questionId: string, optionId: string): number {
  if (results === null || typeof results !== "object" || Array.isArray(results)) return 0;
  const question = (results as Record<string, unknown>)[questionId];
  if (question === null || typeof question !== "object" || Array.isArray(question)) return 0;
  const value = (question as Record<string, unknown>)[optionId];
  return typeof value === "number" && Number.isSafeInteger(value) ? value : 0;
}

export function ResultsPage() {
  const { id } = useParams();
  const { summary, board, error, loading } = useElectionData(id);
  if (loading && summary === null)
    return (
      <main className="content-page">
        <PageTitle eyebrow="RESULTS" title="Decrypting the public count…" />
      </main>
    );
  if (summary === null)
    return (
      <main className="content-page">
        <PageTitle eyebrow="RESULTS" title="Election unavailable." />
        <Notice tone="danger">{error || "Unknown election."}</Notice>
      </main>
    );
  const resultEntry = board.find((entry) => entry.kind === "ballot.result");
  const body = resultEntry?.body as
    { counted?: unknown; totals?: unknown; trustees?: unknown } | undefined;
  const totals = body?.totals;
  const counted = typeof body?.counted === "number" ? body.counted : 0;
  return (
    <main className="content-page results-page">
      <div className="content-topline">
        <Eyebrow>PUBLIC TALLY / {summary.manifest.id}</Eyebrow>
        <StatusPill tone={body ? "success" : "warning"}>
          {body ? "result published" : "awaiting threshold"}
        </StatusPill>
      </div>
      <PageTitle
        eyebrow={summary.manifest.org || "RESULTS"}
        title={body ? "A result you can replay." : "The count is still sealed."}
      >
        {summary.manifest.title} · {counted} latest accepted ballot{counted === 1 ? "" : "s"}{" "}
        counted.
      </PageTitle>
      {error && <Notice tone="danger">{error}</Notice>}
      {!body ? (
        <Panel className="waiting-results">
          <div className="waiting-orbit">
            <span />
          </div>
          <h2 className="display">Waiting for {summary.manifest.trustees.k} trustee partials.</h2>
          <p>Encrypted totals stay hidden until the threshold is met.</p>
          <Link className="text-link" to={`/trustee/${summary.manifest.id}`}>
            Trustee console ↗
          </Link>
        </Panel>
      ) : (
        <div className="result-content">
          <div className="result-summary">
            <Metric label="COUNTED" value={counted} note="latest ballot per credential" />
            <Metric
              label="TRUSTEES"
              value={Array.isArray(body.trustees) ? body.trustees.join(" · ") : "—"}
              note="partial decryptions used"
            />
            <Metric
              label="LOG ENTRY"
              value={resultEntry?.index ?? "—"}
              note="public result event"
            />
          </div>
          {summary.manifest.questions.map((question) => {
            const values = question.options.map((option) => ({
              option,
              count: resultValue(totals, question.id, option.id)
            }));
            const maximum = Math.max(1, ...values.map((item) => item.count));
            return (
              <Panel className="result-question" key={question.id}>
                <div className="result-question-title">
                  <Eyebrow>QUESTION / {question.id}</Eyebrow>
                  <h2 className="display">{question.title}</h2>
                </div>
                <div className="result-bars">
                  {values.map(({ option, count }) => {
                    const percent = counted > 0 ? (count / counted) * 100 : 0;
                    return (
                      <div className="result-bar-row" key={option.id}>
                        <div className="result-label">
                          <span>{option.label}</span>
                          <b className="mono">
                            <CountUp value={count} />
                          </b>
                        </div>
                        <div className="result-bar-track">
                          <motion.span
                            initial={{ scaleX: 0 }}
                            animate={{ scaleX: percent / 100 }}
                            transition={{ duration: 0.8, ease: "easeOut" }}
                            style={{
                              transformOrigin: "left",
                              width: `${Math.max(4, (count / maximum) * 100)}%`
                            }}
                          />
                        </div>
                        <small>{percent.toFixed(1)}%</small>
                      </div>
                    );
                  })}
                </div>
              </Panel>
            );
          })}
          <div className="result-foot">
            <span className="proof-dot" /> Tally published after {summary.manifest.trustees.k} valid
            partial decryptions.
          </div>
          <Link className="button button-secondary" to={`/e/${summary.manifest.id}/verify`}>
            Verify the election proofs ↗
          </Link>
        </div>
      )}
    </main>
  );
}

export function NotFoundPage() {
  return (
    <main className="content-page not-found">
      <div className="not-found-mark">
        <span>4</span>
        <i>0</i>
        <span>4</span>
      </div>
      <Eyebrow>NOTHING IN THE LEDGER</Eyebrow>
      <h1 className="display">This page doesn't exist.</h1>
      <p>Like a good ballot, this route is either valid — or it isn't.</p>
      <Link className="button button-primary" to="/">
        Return to Glass Ballot ↗
      </Link>
    </main>
  );
}
