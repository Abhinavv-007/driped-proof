import { parseVerifierKey, NOTE_SIGNATURE_TYPE } from "@driped/proof";
import type { WitnessConfig } from "./types.js";

export function parseWitnesses(value: string | undefined): WitnessConfig[] {
  if (value === undefined || value === "") return [];
  const parsed: unknown = JSON.parse(value);
  if (!Array.isArray(parsed)) throw new Error("WITNESSES must be a JSON array");
  return parsed.map((item) => {
    if (
      item === null ||
      typeof item !== "object" ||
      typeof item.name !== "string" ||
      typeof item.url !== "string" ||
      typeof item.vkey !== "string"
    ) {
      throw new Error("Invalid witness configuration");
    }
    const key = parseVerifierKey(item.vkey);
    if (key.signatureType !== NOTE_SIGNATURE_TYPE.ed25519Cosignature) {
      throw new Error("Witness verifier keys must use signature type 0x04");
    }
    if (key.name !== item.name) throw new Error("Witness name must match its verifier key");
    const url = new URL(item.url);
    if (
      url.protocol !== "https:" &&
      !(url.protocol === "http:" && ["localhost", "127.0.0.1"].includes(url.hostname))
    ) {
      throw new Error("Witness URLs must use HTTPS or localhost HTTP");
    }
    return item as WitnessConfig;
  });
}
