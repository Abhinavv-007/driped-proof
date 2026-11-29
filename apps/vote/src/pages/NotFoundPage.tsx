import { Link } from "react-router";
import { Eyebrow } from "../components";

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
