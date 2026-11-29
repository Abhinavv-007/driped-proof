import { describe, expect, it } from "vitest";
import { deadlineSchedule, runDeadlineSchedule } from "../src/deadlines.js";
import { initialRightsState, applyEvent } from "@driped/rights";

describe("deadline scheduling", () => {
  it("schedules a reply reminder three days before the deadline", () => {
    const sent = applyEvent(initialRightsState(1, "access"), {
      type: "sent",
      at: 1,
      replyDays: 30
    });
    expect(deadlineSchedule(sent)).toEqual([
      { kind: "reply_reminder", at: 1 + 27 * 86400, expectedStatus: "sent" },
      { kind: "no_reply", at: 1 + 30 * 86400, expectedStatus: "sent" }
    ]);
  });

  it("re-reads state after injected sleeps and exits after a reply", async () => {
    const sent = applyEvent(initialRightsState(1, "access"), {
      type: "sent",
      at: 1,
      replyDays: 30
    });
    const sleeps: number[] = [];
    let now = 1;
    let reads = 0;
    await runDeadlineSchedule(deadlineSchedule(sent), {
      now: () => now,
      sleep: async (seconds) => {
        sleeps.push(seconds);
        now += seconds;
      },
      read: async () => {
        reads += 1;
        return reads === 1 ? sent : applyEvent(sent, { type: "reply", at: sent.replyBy! });
      },
      fire: async () => undefined
    });
    expect(sleeps).toEqual([27 * 86400, 3 * 86400]);
    expect(reads).toBe(2);
  });
});
