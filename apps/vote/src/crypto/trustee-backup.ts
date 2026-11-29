export interface TrusteeBackupContext {
  electionId: string;
  manifestDigest: string;
  trusteeIndex: number;
}

export function backupContextMatches(actual: unknown, expected: TrusteeBackupContext): boolean {
  if (actual === null || typeof actual !== "object" || Array.isArray(actual)) return false;
  const context = actual as Record<string, unknown>;
  return (
    Object.keys(context).sort().join(",") === "electionId,manifestDigest,trusteeIndex" &&
    context.electionId === expected.electionId &&
    context.manifestDigest === expected.manifestDigest &&
    context.trusteeIndex === expected.trusteeIndex
  );
}

export function trusteeCommitmentMatches(derived: unknown, published: unknown): boolean {
  if (
    derived === null ||
    typeof derived !== "object" ||
    Array.isArray(derived) ||
    published === null ||
    typeof published !== "object" ||
    Array.isArray(published)
  ) {
    return false;
  }
  const left = derived as Record<string, unknown>;
  const right = published as Record<string, unknown>;
  const leftK = left.K;
  const rightK = right.K;
  const leftE = left.E;
  const rightE = right.E;
  if (
    !Array.isArray(leftK) ||
    !Array.isArray(rightK) ||
    typeof leftE !== "string" ||
    typeof rightE !== "string"
  ) {
    return false;
  }
  return (
    left.index === right.index &&
    leftE === rightE &&
    leftK.length === rightK.length &&
    leftK.every((value, index) => typeof value === "string" && value === rightK[index])
  );
}
