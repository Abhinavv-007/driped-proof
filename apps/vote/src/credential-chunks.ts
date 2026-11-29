const MAX_REQUEST_BYTES = 60 * 1024;
const MAX_KEYS_PER_CHUNK = 1_000;
const textEncoder = new TextEncoder();

function requestSize(keys: readonly string[], chunk: number, of: number): number {
  return textEncoder.encode(JSON.stringify({ chunk, of, keys })).byteLength;
}

export function chunkCredentialKeys(keys: readonly string[], voters: number): string[][] {
  if (
    !Number.isSafeInteger(voters) ||
    voters < 1 ||
    keys.length !== voters ||
    keys.some((key) => !/^[0-9a-f]{64}$/u.test(key))
  ) {
    throw new Error("Credential keys do not match the election voter count");
  }
  const sortedKeys = [...keys].sort();
  if (sortedKeys.some((key, index) => index > 0 && sortedKeys[index - 1] === key)) {
    throw new Error("Credential keys must be unique");
  }

  let declaredChunks = 1;
  for (let attempt = 0; attempt < 16; attempt += 1) {
    const chunks: string[][] = [];
    let current: string[] = [];
    for (const key of sortedKeys) {
      const candidate = [...current, key];
      if (
        current.length > 0 &&
        (candidate.length > MAX_KEYS_PER_CHUNK ||
          requestSize(candidate, chunks.length, declaredChunks) > MAX_REQUEST_BYTES)
      ) {
        chunks.push(current);
        current = [key];
      } else {
        current = candidate;
      }
      if (
        current.length > MAX_KEYS_PER_CHUNK ||
        requestSize(current, chunks.length, declaredChunks) > MAX_REQUEST_BYTES
      ) {
        throw new Error("A credential does not fit in an upload request");
      }
    }
    if (current.length > 0) chunks.push(current);
    if (chunks.length === declaredChunks) {
      if (chunks.length > voters) throw new Error("Credential upload has too many chunks");
      let cumulative = 0;
      for (let index = 0; index < chunks.length; index += 1) {
        const chunk = chunks[index];
        if (chunk === undefined || chunk.length === 0) {
          throw new Error("Credential upload chunks must not be empty");
        }
        cumulative += chunk.length;
        if (cumulative + (chunks.length - index - 1) > voters) {
          throw new Error("Credential upload cannot satisfy remaining chunks");
        }
        if (
          requestSize(chunk, index, chunks.length) > MAX_REQUEST_BYTES ||
          chunk.length > MAX_KEYS_PER_CHUNK
        ) {
          throw new Error("Credential upload chunk exceeds API limits");
        }
      }
      if (cumulative !== voters) throw new Error("Credential upload is incomplete");
      return chunks;
    }
    declaredChunks = chunks.length;
    if (declaredChunks > voters) throw new Error("Credential upload has too many chunks");
  }
  throw new Error("Unable to size credential upload chunks");
}
