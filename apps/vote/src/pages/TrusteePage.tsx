import { useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router";
import { api } from "../api/client";
import {
  Button,
  Eyebrow,
  Field,
  Notice,
  PageTitle,
  Panel,
  SelectField,
  StatusPill
} from "../components";
import { cryptoClient } from "../crypto/client";
import { createSafeSessionStorage } from "../safe-session";
import {
  clearTrusteeAccess,
  readTrusteeAccess,
  rememberTrusteeSeat,
  saveTrusteeAccess
} from "../trustee-session";
import { downloadText } from "../utils";
import { readableError, useElectionData, boardBodies, hasIndex, labelStatus } from "./shared";

export function TrusteePage() {
  const { id = "" } = useParams();
  const { summary, board, error, loading, refresh } = useElectionData(id);
  const [storageWarning, setStorageWarning] = useState(false);
  const sessionStore = useMemo(
    () =>
      createSafeSessionStorage(
        () => window.sessionStorage,
        () => setStorageWarning(true)
      ),
    []
  );
  const [index, setIndex] = useState(() => readTrusteeAccess(sessionStore, id).index);
  const [token, setToken] = useState(() => readTrusteeAccess(sessionStore, id).token);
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

  useEffect(() => {
    const seats = summary?.manifest.trustees.n;
    if (seats !== undefined && Number(index) > seats) {
      clearTrusteeAccess(sessionStore, id);
      setToken("");
      setIndex("1");
      setTokenDraft("");
      setActionError(
        "Saved trustee seat does not belong to this election. Enter your access again."
      );
    }
  }, [id, index, sessionStore, summary]);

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
    saveTrusteeAccess(sessionStore, id, value, index);
    setToken(value);
    setActionError("");
  };

  const switchTrustee = () => {
    clearTrusteeAccess(sessionStore, id);
    setToken("");
    setTokenDraft("");
    setIndex("1");
    setHandle("");
    setCommit(null);
    setPassphrase("");
    setBackupFile(null);
    setBackupDownloaded(false);
    setBackupSaved(false);
    setFinalBackupDownloaded(false);
    setActionError("");
    setNotice("Trustee access cleared from this tab.");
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
      const encrypted = await cryptoClient.call("trustee.backup", {
        handle,
        passphrase,
        manifest: summary.manifest,
        index: chosenIndex
      });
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
        commits: commitBodies,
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
      const bundle = await api.exportBundle(id);
      const body = await cryptoClient.call("trustee.partial", {
        handle,
        manifest: summary.manifest,
        bundle,
        origin: summary.origin,
        verifierKey: summary.verifierKey,
        witnessKeys: [],
        minCosigners: 0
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
        {storageWarning && (
          <Notice tone="warning">
            Couldn't save progress in this tab — keep the access kit download safe
          </Notice>
        )}
      </main>
    );
  }
  if (summary === null) {
    return (
      <main className="content-page">
        <PageTitle eyebrow="TRUSTEE CONSOLE" title="Election unavailable." />
        <Notice tone="danger">{error || "Unknown election."}</Notice>
        {storageWarning && (
          <Notice tone="warning">
            Couldn't save progress in this tab — keep the access kit download safe
          </Notice>
        )}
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
      {token === "" ? (
        <Panel className="trustee-login">
          <Eyebrow>PRIVATE ACCESS</Eyebrow>
          <h2 className="display">Enter your trustee key.</h2>
          <p>Paste the trustee token from the one-time organizer kit. It stays in this tab only.</p>
          <div className="form-grid">
            <SelectField
              label="Trustee seat"
              value={index}
              onChange={(event) => {
                setIndex(event.target.value);
                rememberTrusteeSeat(sessionStore, id, event.target.value);
              }}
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
            <Button variant="quiet" onClick={switchTrustee} disabled={busy}>
              Switch trustee
            </Button>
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
