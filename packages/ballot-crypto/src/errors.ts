export const VERIFY_ERROR_CODES = [
  "BUNDLE_INVALID",
  "CHECKPOINT_INVALID",
  "CHECKPOINT_UNTRUSTED",
  "CHECKPOINT_ORIGIN",
  "COSIGNER_THRESHOLD",
  "ENTRY_COUNT",
  "ENTRY_INDEX",
  "ENTRY_INVALID",
  "BODY_COMMITMENT",
  "ROOT_MISMATCH",
  "MANIFEST_INVALID",
  "EVENT_ORDER",
  "CEREMONY_INVALID",
  "DKG_DEGENERATE_KEY",
  "CREDENTIALS_INVALID",
  "BALLOT_INVALID",
  "TALLY_INVALID"
] as const;

export type VerifyErrorCode = (typeof VERIFY_ERROR_CODES)[number];

export class BallotError extends Error {
  readonly code: VerifyErrorCode;

  constructor(code: VerifyErrorCode, message: string) {
    super(message);
    this.name = "BallotError";
    this.code = code;
  }
}
