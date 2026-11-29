import { useCallback, useEffect, useState } from "react";
import { motion, useReducedMotion } from "motion/react";
import {
  api,
  ApiError,
  assertBallotIdentity,
  expectedBallotOrigin,
  pinnedLogKey
} from "../api/client";
import { CopyField, Eyebrow, Panel, StatusPill } from "../components";
import type { BoardEntry, ElectionSummary, TokenKit } from "../model";

export const DEFAULT_ID = "garden-vote-2026";

export function readableError(error: unknown): string {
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

export function useElectionData(id: string | undefined) {
  const [summary, setSummary] = useState<ElectionSummary | null>(null);
  const [board, setBoard] = useState<BoardEntry[]>([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    if (id === undefined) return;
    try {
      const current = await api.summary(id);
      const origin = expectedBallotOrigin(id);
      assertBallotIdentity(id, current.origin, current.verifierKey, pinnedLogKey(origin));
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

export function boardBodies(board: readonly BoardEntry[], kind: string): unknown[] {
  return board.filter((entry) => entry.kind === kind).map((entry) => entry.body);
}

export function hasIndex(body: unknown, index: number): boolean {
  return (
    body !== null &&
    typeof body === "object" &&
    !Array.isArray(body) &&
    "index" in body &&
    body.index === index
  );
}

export function labelStatus(status: string): string {
  return status.replaceAll("_", " ");
}

export function HeroIllustration() {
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

export function ScrambleText({ text, active }: { text: string; active: boolean }) {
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

export function CountUp({ value }: { value: number }) {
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

export function StepIllustration({ step }: { step: string }) {
  if (step === "01")
    return (
      <svg
        className="story-illustration encrypt-illustration"
        viewBox="0 0 160 72"
        aria-hidden="true"
      >
        <text className="encrypt-word" x="24" y="44">
          vote
        </text>
        <path className="encrypt-arrow" d="M69 36h20m-7-7 7 7-7 7" />
        <text className="encrypt-hex" x="95" y="42">
          76a9
        </text>
      </svg>
    );
  if (step === "02")
    return (
      <svg
        className="story-illustration publish-illustration"
        viewBox="0 0 160 72"
        aria-hidden="true"
      >
        <path className="tree-branch" d="M80 38v16m-24 0h48M56 54v9m24-9v9m24-9v9" />
        <circle className="tree-node" cx="80" cy="37" r="5" />
        <circle className="tree-node" cx="56" cy="54" r="4" />
        <circle className="tree-node" cx="80" cy="54" r="4" />
        <circle className="tree-node" cx="104" cy="54" r="4" />
        <path className="publish-leaf" d="M80 6c-12 7-13 17-1 22 12-5 11-15 1-22Zm-1 19 7-9" />
      </svg>
    );
  if (step === "03")
    return (
      <svg
        className="story-illustration tally-illustration"
        viewBox="0 0 160 72"
        aria-hidden="true"
      >
        <path className="key-line key-line-a" d="M24 18h40l18 18" />
        <path className="key-line key-line-b" d="M136 18H96L82 36" />
        <path className="key-line key-line-c" d="M80 66V48" />
        <circle className="key-node key-node-a" cx="24" cy="18" r="7" />
        <circle className="key-node key-node-b" cx="136" cy="18" r="7" />
        <circle className="key-node key-node-c" cx="80" cy="66" r="7" />
        <circle className="key-center" cx="80" cy="36" r="6" />
      </svg>
    );
  return (
    <svg className="story-illustration verify-illustration" viewBox="0 0 160 72" aria-hidden="true">
      <circle className="verify-ring" cx="80" cy="36" r="23" />
      <path className="verify-check" d="m68 36 8 8 17-19" />
    </svg>
  );
}

export interface QuestionDraft {
  id: string;
  title: string;
  min: number;
  max: number;
  options: Array<{ id: string; label: string }>;
}

export function toLocalInput(date: Date): string {
  const offset = date.getTimezoneOffset() * 60_000;
  return new Date(date.getTime() - offset).toISOString().slice(0, 16);
}

export function fileName(base: string, id: string): string {
  return `${base}-${id}.json`;
}

export function TokenPanel({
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
        Save the kit before continuing. Only the organizer token is kept in this tab session;
        trustee and credential tokens are never stored here.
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

export interface SealedBallot {
  ballot: unknown;
  reveal: Array<{ q: string; choices: Array<{ o: string; randomness: string; value: number }> }>;
}

export function resultValue(results: unknown, questionId: string, optionId: string): number {
  if (results === null || typeof results !== "object" || Array.isArray(results)) return 0;
  const question = (results as Record<string, unknown>)[questionId];
  if (question === null || typeof question !== "object" || Array.isArray(question)) return 0;
  const value = (question as Record<string, unknown>)[optionId];
  return typeof value === "number" && Number.isSafeInteger(value) ? value : 0;
}
