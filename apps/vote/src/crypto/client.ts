import type { RpcMethod, RpcPayloads, RpcProgress, RpcResponse, RpcResults } from "./protocol";

interface PendingCall {
  resolve(value: unknown): void;
  reject(error: Error): void;
  onProgress?: (progress: RpcProgress) => void;
}

export class CryptoClient {
  private readonly worker: Worker;
  private nextId = 1;
  private readonly pending = new Map<number, PendingCall>();

  constructor(worker = new Worker(new URL("./worker.ts", import.meta.url), { type: "module" })) {
    this.worker = worker;
    this.worker.addEventListener("message", (event: MessageEvent<unknown>) => {
      const message = event.data;
      if (
        message !== null &&
        typeof message === "object" &&
        "kind" in message &&
        message.kind === "progress"
      ) {
        const progressMessage = message as unknown as {
          id: number;
          progress: RpcProgress;
        };
        this.pending.get(progressMessage.id)?.onProgress?.(progressMessage.progress);
        return;
      }
      if (message === null || typeof message !== "object" || !("id" in message)) return;
      const response = message as RpcResponse;
      const call = this.pending.get(response.id);
      if (call === undefined) return;
      this.pending.delete(response.id);
      if (response.ok) call.resolve(response.value);
      else call.reject(new Error(response.error));
    });
    this.worker.addEventListener("error", () => {
      for (const call of this.pending.values()) call.reject(new Error("Crypto worker unavailable"));
      this.pending.clear();
    });
  }

  call<M extends RpcMethod>(
    method: M,
    payload: RpcPayloads[M],
    onProgress?: (progress: RpcProgress) => void
  ): Promise<RpcResults[M]> {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, {
        resolve: (value) => resolve(value as RpcResults[M]),
        reject,
        ...(onProgress === undefined ? {} : { onProgress })
      });
      this.worker.postMessage({ id, method, payload });
    });
  }

  terminate(): void {
    this.worker.terminate();
    for (const call of this.pending.values()) call.reject(new Error("Crypto worker terminated"));
    this.pending.clear();
  }
}

class LazyCryptoClient {
  private client: CryptoClient | null = null;

  call<M extends RpcMethod>(
    method: M,
    payload: RpcPayloads[M],
    onProgress?: (progress: RpcProgress) => void
  ): Promise<RpcResults[M]> {
    this.client ??= new CryptoClient();
    return this.client.call(method, payload, onProgress);
  }

  terminate(): void {
    this.client?.terminate();
    this.client = null;
  }
}

export const cryptoClient = new LazyCryptoClient();
