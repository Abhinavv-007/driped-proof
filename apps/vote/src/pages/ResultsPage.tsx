import { Link, useParams } from "react-router";
import { motion } from "motion/react";
import { Eyebrow, Metric, Notice, PageTitle, Panel, StatusPill } from "../components";
import { useElectionData, CountUp, resultValue } from "./shared";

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
