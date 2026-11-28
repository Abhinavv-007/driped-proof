/** Error raised when input or proof data does not satisfy the Driped Proof format. */
export class ProofError extends Error {
  /** Stable machine-readable failure category. */
  readonly code: string;

  constructor(message: string, code = "INVALID_PROOF") {
    super(message);
    this.name = "ProofError";
    this.code = code;
  }
}

/** Raise a typed protocol error when a condition is false. */
export function invariant(condition: unknown, message: string, code?: string): asserts condition {
  if (!condition) throw new ProofError(message, code);
}
