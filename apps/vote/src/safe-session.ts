export type SessionStorageLike = Pick<Storage, "getItem" | "setItem" | "removeItem">;

export function createSafeSessionStorage(
  getStorage: () => SessionStorageLike,
  onFailure: () => void
): SessionStorageLike {
  let reportedFailure = false;
  const reportFailure = () => {
    if (reportedFailure) return;
    reportedFailure = true;
    try {
      const notify = () => {
        try {
          onFailure();
        } catch {
          return;
        }
      };
      if (typeof queueMicrotask === "function") queueMicrotask(notify);
      else void Promise.resolve().then(notify);
    } catch {
      return;
    }
  };
  const safely = <T>(operation: (storage: SessionStorageLike) => T, fallback: T): T => {
    try {
      return operation(getStorage());
    } catch {
      reportFailure();
      return fallback;
    }
  };
  return {
    getItem: (key) => safely((storage) => storage.getItem(key), null),
    setItem: (key, value) => safely((storage) => storage.setItem(key, value), undefined),
    removeItem: (key) => safely((storage) => storage.removeItem(key), undefined)
  };
}
