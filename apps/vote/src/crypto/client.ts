import type { RpcMethod, RpcPayloads, RpcProgress, RpcResponse, RpcResults } from "./protocol";
import workerUrl from "./worker.ts?worker&url";

interface ScriptURLPolicy {
  createScriptURL(value: string): unknown;
}

interface ScriptURLPolicyFactory {
  createPolicy(name: string, policy: { createScriptURL(value: string): string }): ScriptURLPolicy;
}

export function createWorkerScriptPolicy(
  workerUrl: URL,
  origin: string,
  trustedTypes?: ScriptURLPolicyFactory
): ScriptURLPolicy | undefined {
  if (workerUrl.origin !== origin) throw new TypeError("Worker URL must be same-origin");
  if (trustedTypes === undefined) return undefined;
  return trustedTypes.createPolicy("glass-worker", {
    createScriptURL(value) {
      if (value !== workerUrl.href || new URL(value).origin !== origin) {
        throw new TypeError("Worker URL is not the bundled same-origin worker");
      }
      return value;
    }
  });
}

let workerPolicy: ScriptURLPolicy | undefined;
let policyWorkerUrl: string | undefined;

function bundledWorkerUrl(): string {
  const url = new URL(workerUrl, window.location.href);
  const factory = (window as Window & { trustedTypes?: ScriptURLPolicyFactory }).trustedTypes;
  if (factory === undefined) return url.href;
  if (workerPolicy === undefined) {
    workerPolicy = createWorkerScriptPolicy(url, window.location.origin, factory);
    policyWorkerUrl = url.href;
  }
  if (url.href !== policyWorkerUrl || workerPolicy === undefined) {
    throw new TypeError("Worker URL does not match the trusted bundle");
  }
  return workerPolicy.createScriptURL(url.href) as string;
}

interface PendingCall {
  resolve(value: unknown): void;
  reject(error: Error): void;
  onProgress?: (progress: RpcProgress) => void;
}

export class CryptoClient {
  private readonly worker: Worker;
  private nextId = 1;
  private readonly pending = new Map<number, PendingCall>();

  constructor(worker = new Worker(bundledWorkerUrl(), { type: "module" })) {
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
