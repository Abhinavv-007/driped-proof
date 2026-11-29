import { Link } from "react-router";
import { Eyebrow, Panel } from "../components";
import { HeroIllustration, StepIllustration } from "./shared";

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
              <StepIllustration step={number} />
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
