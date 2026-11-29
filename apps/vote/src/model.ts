export interface BallotOption {
  id: string;
  label: string;
}

export interface BallotQuestion {
  id: string;
  title: string;
  min: number;
  max: number;
  options: BallotOption[];
}

export interface BallotManifest {
  v: 1;
  id: string;
  title: string;
  org: string;
  questions: BallotQuestion[];
  opens: number;
  closes: number;
  trustees: { n: number; k: number };
  trusteeNames: string[];
  voters: number;
  clientBundleHash: string;
}

export interface Receipt {
  v: 1;
  origin: string;
  index: number;
  entry: string;
  checkpoint: string;
  proof: string[];
}

export interface ElectionSummary {
  manifest: BallotManifest;
  status: string;
  counts: {
    trusteeCommits: number;
    trusteeShares: number;
    credentialChunks: number;
    credentials: number;
    casts: number;
    partialDecryptions: number;
  };
  checkpoint: string | null;
  origin: string;
  verifierKey: string;
  logPending: boolean;
}

export interface BoardEntry {
  index: number;
  kind: string;
  t: number;
  body: unknown;
}

export interface EntryResponse {
  index: number;
  receipt: Receipt;
}

export interface CastResponse extends EntryResponse {
  tracker: string;
  checkpoint: string;
}

export interface TokenKit {
  organizerToken: string;
  trusteeTokens: string[];
  credentialToken: string;
  logPending?: boolean;
}

export interface ElectionBundle {
  v: 1;
  origin: string;
  checkpoint: string;
  entries: Array<{ index: number; entry: string; body: unknown }>;
}

export interface AggregateItem {
  q: string;
  o: string;
  A: string;
  B: string;
}
