import { describe, expect, it } from "vitest";
import { createSafeSessionStorage } from "../src/safe-session";

describe("safe session storage", () => {
  it("never throws on storage failures and reports one warning", async () => {
    let failures = 0;
    const storage = createSafeSessionStorage(
      () => ({
        getItem: () => {
          throw new Error("storage blocked");
        },
        setItem: () => {
          throw new Error("storage blocked");
        },
        removeItem: () => {
          throw new Error("storage blocked");
        }
      }),
      () => {
        failures += 1;
      }
    );

    expect(storage.getItem("organizer-progress")).toBeNull();
    expect(() => storage.setItem("organizer:test", "token")).not.toThrow();
    expect(() => storage.removeItem("organizer:test")).not.toThrow();
    await Promise.resolve();
    expect(failures).toBe(1);
  });
});
