export const PROOF_HOST = "proof.abhnv.in";

export function auditOrigin(logId: string): string {
  return `${PROOF_HOST}/audit/${logId}`;
}
