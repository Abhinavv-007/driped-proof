import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ChangeEvent, FormEvent } from "react";
import {
  api,
  assertBallotIdentity,
  expectedBallotOrigin,
  pinnedLogKey,
  publicBaseUrl
} from "../api/client";
import { Button, Eyebrow, Field, Metric, Notice, PageTitle, Panel } from "../components";
import { TurnstileWidget } from "../TurnstileWidget";
import { cryptoClient } from "../crypto/client";
import type { CredentialRecord } from "../crypto/protocol";
import { chunkCredentialKeys } from "../credential-chunks";
import { useSession } from "../state";
import type { BallotManifest, BoardEntry, TokenKit } from "../model";
import { createSafeSessionStorage } from "../safe-session";
import {
  clearOrganizerSession,
  creationWindowError,
  parseVoterCsv,
  parseOrganizerKit,
  readOrganizerProgress,
  readOrganizerToken,
  saveOrganizerProgress,
  saveOrganizerToken
} from "../organizer-session";
import { downloadText, formatDate } from "../utils";
import { DEFAULT_ID, readableError, toLocalInput, fileName, TokenPanel } from "./shared";
import type { QuestionDraft } from "./shared";

function credentialChunkCount(board: readonly BoardEntry[]): number {
  const entry = board.find((candidate) => candidate.kind === "ballot.credentials");
  if (entry === undefined || entry.body === null || typeof entry.body !== "object") return 0;
  const count = (entry.body as Record<string, unknown>).of;
  return typeof count === "number" && Number.isSafeInteger(count) && count > 0 ? count : 0;
}

async function readCredentialEntries(election: string): Promise<BoardEntry[]> {
  const entries: BoardEntry[] = [];
  let from = 0;
  for (;;) {
    const page = await api.board(election, from, 200);
    entries.push(...page.filter((entry) => entry.kind === "ballot.credentials"));
    if (page.length < 200) return entries;
    const last = page.at(-1);
    if (last === undefined) return entries;
    from = last.index + 1;
  }
}

function uploadedCredentialKeys(entries: readonly BoardEntry[], totalChunks: number): string[] {
  return entries.flatMap((entry, index) => {
    const body = entry.body;
    if (body === null || typeof body !== "object" || Array.isArray(body)) {
      throw new Error("The uploaded credential log is invalid");
    }
    const chunk = body as Record<string, unknown>;
    if (
      chunk.chunk !== index ||
      chunk.of !== totalChunks ||
      !Array.isArray(chunk.keys) ||
      chunk.keys.length === 0 ||
      !chunk.keys.every((key) => typeof key === "string" && /^[0-9a-f]{64}$/u.test(key))
    ) {
      throw new Error("The uploaded credential log is invalid");
    }
    return chunk.keys as string[];
  });
}

export function OrganizerPage() {
  const { setTokenKit } = useSession();
  const turnstileSitekey = import.meta.env.VITE_TURNSTILE_SITEKEY?.trim() ?? "";
  const [storageWarning, setStorageWarning] = useState(false);
  const sessionStore = useMemo(
    () =>
      createSafeSessionStorage(
        () => window.sessionStorage,
        () => setStorageWarning(true)
      ),
    []
  );
  const [initialProgress] = useState(() => readOrganizerProgress(sessionStore));
  const now = useMemo(() => Date.now(), []);
  const [step, setStep] = useState(initialProgress?.step ?? 1);
  const [id, setId] = useState(initialProgress?.election ?? DEFAULT_ID);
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
  const [initialOrganizerToken] = useState(() =>
    initialProgress === null
      ? ""
      : (readOrganizerToken(sessionStore, initialProgress.election) ?? "")
  );
  const [organizerToken, setOrganizerToken] = useState(initialOrganizerToken);
  const [credentials, setCredentials] = useState<CredentialRecord[]>([]);
  const [credentialChunks, setCredentialChunks] = useState<string[][]>([]);
  const [uploaded, setUploaded] = useState(0);
  const [uploadedCredentials, setUploadedCredentials] = useState(0);
  const [credentialChunkTotal, setCredentialChunkTotal] = useState(0);
  const [csvSaved, setCsvSaved] = useState(false);
  const [keysSaved, setKeysSaved] = useState(false);
  const [pending, setPending] = useState(false);
  const [opened, setOpened] = useState(false);
  const [closed, setClosed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [validationError, setValidationError] = useState("");
  const [notice, setNotice] = useState("");
  const [turnstileToken, setTurnstileToken] = useState("");
  const [turnstileResetKey, setTurnstileResetKey] = useState(0);
  const accessKitInput = useRef<HTMLInputElement>(null);
  const voterFileInput = useRef<HTMLInputElement>(null);
  const totalCredentialChunks = credentialChunks.length || credentialChunkTotal;
  const resetCredentialState = useCallback(() => {
    setCredentials([]);
    setCredentialChunks([]);
    setUploaded(0);
    setUploadedCredentials(0);
    setCredentialChunkTotal(0);
    setCsvSaved(false);
  }, []);
  const restoreManifestDraft = useCallback((value: BallotManifest) => {
    setId(value.id);
    setTitle(value.title);
    setOrg(value.org);
    setVoters(String(value.voters));
    setTrusteeN(String(value.trustees.n));
    setTrusteeK(String(value.trustees.k));
    setOpens(toLocalInput(new Date(value.opens * 1000)));
    setCloses(toLocalInput(new Date(value.closes * 1000)));
    setQuestions(
      value.questions.map((question) => ({
        ...question,
        options: question.options.map((option) => ({ ...option }))
      }))
    );
  }, []);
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
  const manifestDraftSignature = useMemo(() => JSON.stringify(manifestDraft), [manifestDraft]);
  const previousManifestDraftSignature = useRef(manifestDraftSignature);

  useEffect(() => {
    if (manifest === null || step === 1) return;
    saveOrganizerProgress(sessionStore, manifest.id, step);
  }, [manifest, sessionStore, step]);

  useEffect(() => {
    if (previousManifestDraftSignature.current === manifestDraftSignature) return;
    previousManifestDraftSignature.current = manifestDraftSignature;
    if (step !== 1) return;
    resetCredentialState();
  }, [manifestDraftSignature, resetCredentialState, step]);

  useEffect(() => {
    if (initialProgress === null || initialOrganizerToken === "") return;
    let active = true;
    void (async () => {
      try {
        const current = await api.summary(initialProgress.election);
        const origin = expectedBallotOrigin(initialProgress.election);
        assertBallotIdentity(
          initialProgress.election,
          current.origin,
          current.verifierKey,
          pinnedLogKey(origin)
        );
        const credentialEntries = await readCredentialEntries(initialProgress.election);
        if (!active) return;
        const isClosed = current.status === "closed" || current.status === "complete";
        const isOpened = current.status === "open" || current.status === "closing" || isClosed;
        const restoredStep =
          current.status === "setup" && current.counts.credentials < current.manifest.voters
            ? Math.max(2, Math.min(initialProgress.step, 3))
            : 4;
        setManifest(current.manifest);
        restoreManifestDraft(current.manifest);
        setKit(null);
        setUploaded(current.counts.credentialChunks);
        setUploadedCredentials(current.counts.credentials);
        setCredentialChunkTotal(credentialChunkCount(credentialEntries));
        setPending(current.logPending);
        setOpened(isOpened);
        setClosed(isClosed);
        setStep(restoredStep);
        setNotice(
          "Organizer progress restored from this tab. Re-upload the access kit to continue."
        );
      } catch (cause) {
        if (active) setError(readableError(cause));
      }
    })();
    return () => {
      active = false;
    };
  }, [initialOrganizerToken, initialProgress, restoreManifestDraft]);

  useEffect(() => {
    if (step !== 1) return;
    const windowError = creationWindowError(manifestDraft.opens, manifestDraft.closes);
    if (windowError !== null) {
      setValidationError(windowError);
      return;
    }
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
    if (turnstileSitekey !== "" && turnstileToken === "") {
      setError("Complete the Turnstile check before creating the election.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const manifestValue = manifestDraft;
      const windowError = creationWindowError(manifestValue.opens, manifestValue.closes);
      if (windowError !== null) throw new Error(windowError);
      await cryptoClient.call("manifest.validate", { manifest: manifestValue });
      const created = await api.createElection(
        manifestValue,
        turnstileSitekey === "" ? undefined : turnstileToken
      );
      resetCredentialState();
      setManifest(manifestValue);
      setKit(created.tokens);
      setOrganizerToken(created.tokens.organizerToken);
      setTokenKit(created.tokens);
      setPending(created.pending);
      setStep(2);
      saveOrganizerToken(sessionStore, manifestValue.id, created.tokens.organizerToken);
    } catch (cause) {
      setError(readableError(cause));
      if (turnstileSitekey !== "") {
        setTurnstileToken("");
        setTurnstileResetKey((current) => current + 1);
      }
    } finally {
      setBusy(false);
    }
  };

  const resumeAccessKit = async (file: File) => {
    setBusy(true);
    setError("");
    try {
      const parsed = parseOrganizerKit(JSON.parse(await file.text()) as unknown);
      const current = await api.summary(parsed.election);
      const origin = expectedBallotOrigin(parsed.election);
      assertBallotIdentity(
        parsed.election,
        current.origin,
        current.verifierKey,
        pinnedLogKey(origin)
      );
      if (
        current.manifest.id !== parsed.election ||
        current.manifest.trustees.n !== parsed.kit.trusteeTokens.length
      ) {
        throw new Error("Access kit does not match this election");
      }
      const credentialEntries = await readCredentialEntries(parsed.election);
      const isClosed = current.status === "closed" || current.status === "complete";
      const isOpened = current.status === "open" || current.status === "closing" || isClosed;
      const nextStep =
        current.status === "setup" && current.counts.credentials < current.manifest.voters ? 3 : 4;
      setId(parsed.election);
      setManifest(current.manifest);
      restoreManifestDraft(current.manifest);
      setKit(parsed.kit);
      setTokenKit(parsed.kit);
      setOrganizerToken(parsed.kit.organizerToken);
      saveOrganizerToken(sessionStore, parsed.election, parsed.kit.organizerToken);
      setUploaded(current.counts.credentialChunks);
      setUploadedCredentials(current.counts.credentials);
      setCredentialChunkTotal(credentialChunkCount(credentialEntries));
      setCredentials([]);
      setCredentialChunks([]);
      setCsvSaved(false);
      setPending(current.logPending);
      setOpened(isOpened);
      setClosed(isClosed);
      setStep(nextStep);
      setNotice("Access kit verified. Public status and upload progress are restored.");
    } catch (cause) {
      setError(readableError(cause));
    } finally {
      setBusy(false);
    }
  };

  const onAccessKitChange = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.currentTarget.files?.[0];
    event.currentTarget.value = "";
    if (file !== undefined) void resumeAccessKit(file);
  };

  const loadVotersFile = async (file: File) => {
    if (manifest === null || kit === null) return;
    setBusy(true);
    setError("");
    try {
      const rows = parseVoterCsv(await file.text(), manifest.id);
      if (rows.length !== manifest.voters) {
        throw new Error("The voters file does not match this election.");
      }
      const restoredCredentials: CredentialRecord[] = [];
      for (const row of rows) {
        const publicKey = await cryptoClient.call("credential.publicKey", { secret: row.secret });
        if (publicKey !== row.publicKey) {
          throw new Error("A private voter link does not match its public credential.");
        }
        restoredCredentials.push({ publicKey, secret: row.secret });
      }
      const chunks = chunkCredentialKeys(
        restoredCredentials.map((credential) => credential.publicKey),
        manifest.voters
      );
      const expectedKeys = chunks.flat();
      const current = await api.summary(manifest.id);
      const origin = expectedBallotOrigin(manifest.id);
      assertBallotIdentity(manifest.id, current.origin, current.verifierKey, pinnedLogKey(origin));
      const entries = await readCredentialEntries(manifest.id);
      const existingKeys = uploadedCredentialKeys(entries, chunks.length);
      if (
        current.counts.credentialChunks !== entries.length ||
        current.counts.credentials !== existingKeys.length ||
        existingKeys.length > manifest.voters ||
        existingKeys.some((key, index) => key !== expectedKeys[index])
      ) {
        throw new Error("The voters file does not match credentials already uploaded.");
      }
      setCredentials(restoredCredentials);
      setCredentialChunks(chunks);
      setCsvSaved(true);
      setUploaded(entries.length);
      setUploadedCredentials(existingKeys.length);
      setCredentialChunkTotal(chunks.length);
      setNotice("Voters file verified against the uploaded credentials. The upload can resume.");
    } catch (cause) {
      setError(readableError(cause));
    } finally {
      setBusy(false);
    }
  };

  const onVoterFileChange = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.currentTarget.files?.[0];
    event.currentTarget.value = "";
    if (file !== undefined) void loadVotersFile(file);
  };

  const checkPublication = useCallback(async () => {
    if (manifest === null || !pending) return;
    try {
      const current = await api.summary(manifest.id);
      const origin = expectedBallotOrigin(manifest.id);
      assertBallotIdentity(manifest.id, current.origin, current.verifierKey, pinnedLogKey(origin));
      setOpened(["open", "closing", "closed", "complete"].includes(current.status));
      setClosed(["closed", "complete"].includes(current.status));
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
      const chunks = chunkCredentialKeys(
        result.map((credential) => credential.publicKey),
        manifest.voters
      );
      setCredentials(result);
      setCredentialChunks(chunks);
      setUploaded(0);
      setUploadedCredentials(0);
      setCredentialChunkTotal(chunks.length);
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
    setBusy(true);
    setError("");
    try {
      for (let chunk = uploaded; chunk < credentialChunks.length; chunk += 1) {
        const keys = credentialChunks[chunk];
        if (keys === undefined) throw new Error("Credential upload chunk is missing");
        await api.credentials(manifest.id, kit.credentialToken, {
          chunk,
          of: credentialChunks.length,
          keys
        });
        setUploaded(chunk + 1);
        setUploadedCredentials((current) => current + keys.length);
      }
      setNotice("Every public credential is on the log.");
    } catch (cause) {
      setError(readableError(cause));
    } finally {
      setBusy(false);
    }
  };

  const openElection = async () => {
    if (manifest === null || organizerToken === "") return;
    setBusy(true);
    setError("");
    try {
      await api.open(manifest.id, organizerToken, { election: manifest.id });
      setOpened(true);
      setStep(4);
    } catch (cause) {
      setError(readableError(cause));
    } finally {
      setBusy(false);
    }
  };

  const closeElection = async () => {
    if (manifest === null || organizerToken === "") return;
    setBusy(true);
    setError("");
    try {
      await api.close(manifest.id, organizerToken, {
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

  const startNewElection = () => {
    if (
      manifest === null ||
      !window.confirm(
        "Start a new election? Make sure you have already saved the current access kit. It cannot be recovered after this session is cleared."
      )
    ) {
      return;
    }
    clearOrganizerSession(sessionStore, manifest.id);
    resetCredentialState();
    setManifest(null);
    setKit(null);
    setOrganizerToken("");
    setTokenKit(null);
    setPending(false);
    setOpened(false);
    setClosed(false);
    setKeysSaved(false);
    setStep(1);
    setId(`election-${Date.now().toString(36)}`);
    const freshNow = Date.now();
    setOpens(toLocalInput(new Date(freshNow)));
    setCloses(toLocalInput(new Date(freshNow + 7 * 24 * 60 * 60_000)));
    setTurnstileToken("");
    setTurnstileResetKey((current) => current + 1);
    setError("");
    setNotice("");
  };

  return (
    <main className="content-page organizer-page">
      <input
        ref={accessKitInput}
        type="file"
        accept="application/json,.json"
        aria-label="Access kit JSON"
        hidden
        onChange={onAccessKitChange}
      />
      <input
        ref={voterFileInput}
        type="file"
        accept="text/csv,.csv"
        aria-label="Voters CSV"
        hidden
        onChange={onVoterFileChange}
      />
      <div className="content-topline">
        <Eyebrow>ORGANIZER STUDIO / 01</Eyebrow>
        <div className="button-row">
          {manifest !== null && (
            <Button variant="quiet" onClick={startNewElection} disabled={busy}>
              Start a new election
            </Button>
          )}
          <span className="mono">PRIVATE SETUP · PUBLIC PROOF</span>
        </div>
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
      {storageWarning && (
        <Notice tone="warning">
          Couldn't save progress in this tab — keep the access kit download safe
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
              {turnstileSitekey !== "" && (
                <div className="turnstile-section">
                  <p className="eyebrow">SECURE CREATION</p>
                  <TurnstileWidget
                    key={turnstileResetKey}
                    sitekey={turnstileSitekey}
                    onToken={setTurnstileToken}
                    resetKey={turnstileResetKey}
                  />
                </div>
              )}
              <Button
                type="submit"
                className="full-button"
                disabled={busy || (turnstileSitekey !== "" && turnstileToken === "")}
              >
                {busy ? "Validating…" : "Validate & create"} <span aria-hidden="true">→</span>
              </Button>
              <p
                className={validationError ? "validation-status invalid" : "validation-status"}
                role="status"
              >
                {validationError || "Manifest and maximum proof sizes are being checked locally."}
              </p>
              <small>Validation runs locally before the manifest is published.</small>
              <Button
                type="button"
                variant="quiet"
                onClick={() => accessKitInput.current?.click()}
                disabled={busy}
              >
                Resume with access kit
              </Button>
            </Panel>
          </aside>
        </form>
      )}

      {step === 2 && manifest && kit === null && (
        <div className="wizard-content">
          <Panel>
            <Eyebrow>SESSION RESTORED / {manifest.id}</Eyebrow>
            <h2 className="display">Resume with your access kit.</h2>
            <p>
              Public election status is restored. Load the access kit to continue the private
              organizer steps.
            </p>
            <Button onClick={() => accessKitInput.current?.click()} disabled={busy}>
              Resume with access kit
            </Button>
          </Panel>
        </div>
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

      {step === 3 && manifest && (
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
                value={`${uploaded} / ${totalCredentialChunks || "—"}`}
                note={`${uploadedCredentials} / ${manifest.voters} public keys`}
              />
              <Metric label="SECRET LINKS" value="CSV" note="download once, share privately" />
            </div>
            <div className="button-row">
              {kit !== null &&
                credentials.length === 0 &&
                uploadedCredentials < manifest.voters && (
                  <Button
                    variant="secondary"
                    onClick={() => voterFileInput.current?.click()}
                    disabled={busy}
                  >
                    Load voters.csv to resume
                  </Button>
                )}
              <Button
                variant="secondary"
                onClick={() => void generateCredentials()}
                disabled={busy || credentials.length > 0 || uploadedCredentials > 0 || kit === null}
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
                  kit === null ||
                  busy ||
                  uploaded === totalCredentialChunks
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
            {kit !== null && uploadedCredentials > 0 && credentials.length === 0 && (
              <Notice tone="warning" title="Upload paused">
                Load the downloaded voters.csv to re-derive voter keys and verify the uploaded
                prefix before continuing. The private keys are not recoverable from the public log.
              </Notice>
            )}
            {uploaded > 0 && totalCredentialChunks > 0 && (
              <div
                className="progress-track"
                role="progressbar"
                aria-valuenow={uploaded}
                aria-valuemin={0}
                aria-valuemax={totalCredentialChunks}
              >
                <span style={{ width: `${(uploaded / totalCredentialChunks) * 100}%` }} />
              </div>
            )}
            {kit === null && (
              <Notice tone="warning">
                Re-upload the access kit to continue credential setup. Private voter keys are not
                stored in this tab session.
              </Notice>
            )}
          </Panel>
          <div className="wizard-footer">
            <Button variant="quiet" onClick={() => setStep(2)}>
              ← Access kit
            </Button>
            <Button
              onClick={() => setStep(4)}
              disabled={organizerToken === "" || uploadedCredentials !== manifest.voters || pending}
            >
              Prepare to open <span aria-hidden="true">→</span>
            </Button>
          </div>
        </div>
      )}

      {step === 4 && manifest && organizerToken !== "" && (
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
            <a
              href={`${import.meta.env.BASE_URL.replace(/\/+$/u, "")}/e/${manifest.id}`}
              target="_blank"
              rel="noopener noreferrer"
              className="text-link"
            >
              View public election page ↗
            </a>
          </Panel>
        </div>
      )}
    </main>
  );
}
