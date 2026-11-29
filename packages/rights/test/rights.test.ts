import { readFileSync } from "node:fs";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  COMMENCEMENT_UNIX_SECONDS,
  RightsError,
  applyEvent,
  canOpen,
  gmailComposeUrl,
  initialRightsState,
  messageCommitment,
  newRequestToken,
  parseRequestToken,
  renderTemplate,
  rightsEntry,
  sentMessageQuery,
  templateMode
} from "../src/index.js";

const rightsStateVectors = (
  JSON.parse(
    readFileSync(new URL("../../../spec/vectors/rights.json", import.meta.url), "utf8")
  ) as {
    stateVectors: Array<{
      sentAt: number;
      replyBy?: number;
      noReplyAt?: number;
      at: number;
      receivedAt: number;
      expected: { status?: string; late?: boolean | null; error?: string };
    }>;
  }
).stateVectors;

describe("request tokens", () => {
  it("generates checked tokens and round trips arbitrary seven-byte sources", () => {
    fc.assert(
      fc.property(fc.uint8Array({ minLength: 7, maxLength: 7 }), (bytes) => {
        const token = newRequestToken(() => bytes);
        expect(token).toMatch(/^DPDP-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/u);
        expect(parseRequestToken(token.toLowerCase())).toBe(token);
      })
    );
  });

  it("rejects invalid alphabets and check characters", () => {
    expect(() => parseRequestToken("DPDP-ABCI-2345")).toThrow(RightsError);
    const token = newRequestToken(() => new Uint8Array(7));
    const replacement = token.endsWith("0") ? "1" : "0";
    expect(() => parseRequestToken(`${token.slice(0, -1)}${replacement}`)).toThrow(RightsError);
  });
});

describe("templates", () => {
  const context = {
    companyName: "Example\r\nBcc: attacker@example.invalid",
    identifier: { kind: "email" as const, value: "person@example.invalid" },
    userName: "A\u0000da",
    userEmail: "person@example.invalid",
    token: newRequestToken(() => new Uint8Array(7)),
    sentAt: 1_800_000_000,
    replyBy: 1_802_592_000,
    mode: "statutory" as const
  };

  it("strips controls from interpolated headers and cites the right section", () => {
    const result = renderTemplate("withdrawal", context);
    expect(result.subject).toContain(context.token);
    expect(result.subject).not.toMatch(/[\r\n]/u);
    expect(result.body).not.toContain("\u0000");
    expect(result.body).toContain("section 6(4)");
    expect(result.body).not.toMatch(/(?:^|\n)Bcc:/u);
  });

  it("requires correction and nomination details and references a grievance", () => {
    expect(() => renderTemplate("correction", context)).toThrow(RightsError);
    expect(() => renderTemplate("nomination", { ...context, nomineeName: "Nominee" })).toThrow(
      RightsError
    );
    const grievance = renderTemplate("grievance", {
      ...context,
      originalToken: context.token,
      originalSentAt: context.sentAt
    });
    expect(grievance.body).toContain("section 13(3)");
    expect(grievance.body).toContain("Rule 14");
    expect(grievance.body).toContain("Original request token");
  });

  it("uses the commencement boundary with an overridable clock", () => {
    expect(templateMode(COMMENCEMENT_UNIX_SECONDS - 1)).toBe("courtesy");
    expect(templateMode(COMMENCEMENT_UNIX_SECONDS)).toBe("statutory");
    expect(templateMode(100, 200)).toBe("courtesy");
  });
});

describe("request state", () => {
  it("enforces deadlines, receipts, penalty acknowledgements, and close rules", () => {
    const draft = initialRightsState(100, "access");
    const sent = applyEvent(draft, { type: "sent", at: 101 });
    expect(sent.replyBy).toBe(101 + 30 * 86400);
    expect(() => applyEvent(sent, { type: "no_reply", at: 102 })).toThrow(RightsError);
    const noReply = applyEvent(sent, { type: "no_reply", at: sent.replyBy ?? 0 });
    expect(() =>
      applyEvent(noReply, {
        type: "grievance_sent",
        at: noReply.lastEventAt,
        penaltyAcknowledged: false
      })
    ).toThrow(RightsError);
    const grievance = applyEvent(noReply, {
      type: "grievance_sent",
      at: noReply.lastEventAt,
      penaltyAcknowledged: true
    });
    const overdue = applyEvent(grievance, {
      type: "grievance_overdue",
      at: (grievance.grievanceSentAt ?? 0) + 90 * 86400
    });
    expect(() =>
      applyEvent(overdue, {
        type: "board_ready",
        at: overdue.lastEventAt,
        penaltyAcknowledged: false
      })
    ).toThrow(RightsError);
    const boardReady = applyEvent(overdue, {
      type: "board_ready",
      at: overdue.lastEventAt,
      penaltyAcknowledged: true
    });
    expect(applyEvent(boardReady, { type: "closed", at: boardReady.lastEventAt }).status).toBe(
      "closed"
    );
    expect(() => applyEvent(draft, { type: "closed", at: draft.lastEventAt })).toThrow(RightsError);
  });

  it("records late replies and permits overdue grievances to be answered", () => {
    const sent = applyEvent(initialRightsState(100, "access"), {
      type: "sent",
      at: 100,
      replyDays: 7
    });
    const noReply = applyEvent(sent, { type: "no_reply", at: sent.replyBy! });
    const lateReply = applyEvent(noReply, { type: "reply", at: noReply.lastEventAt + 1 });
    expect(lateReply).toMatchObject({ status: "replied", late: true });
    const grievance = applyEvent(lateReply, {
      type: "grievance_sent",
      at: lateReply.lastEventAt + 1,
      penaltyAcknowledged: true
    });
    const overdue = applyEvent(grievance, {
      type: "grievance_overdue",
      at: grievance.grievanceSentAt! + 90 * 86400
    });
    expect(
      applyEvent(overdue, {
        type: "grievance_answered",
        at: overdue.lastEventAt + 1,
        unsatisfactory: false
      })
    ).toMatchObject({ status: "grievance_answered", late: true });
    expect(
      applyEvent(overdue, {
        type: "board_ready",
        at: overdue.lastEventAt + 1,
        penaltyAcknowledged: true
      }).status
    ).toBe("board_ready");
  });

  it("classifies reply and grievance lateness by receivedAt", () => {
    const sent = applyEvent(initialRightsState(100, "access"), {
      type: "sent",
      at: 100,
      replyDays: 7
    });
    const noReply = applyEvent(sent, { type: "no_reply", at: sent.replyBy! });
    const onTimeReply = applyEvent(noReply, {
      type: "reply",
      at: noReply.lastEventAt + 1,
      receivedAt: sent.replyBy! - 1
    });
    expect(onTimeReply).toMatchObject({ status: "replied" });
    expect(onTimeReply).not.toHaveProperty("late");
    expect(
      applyEvent(noReply, {
        type: "reply",
        at: noReply.lastEventAt + 2,
        receivedAt: sent.replyBy! + 1
      })
    ).toMatchObject({ status: "replied", late: true });

    expect(() =>
      applyEvent(sent, {
        type: "reply",
        at: sent.lastEventAt + 1,
        receivedAt: sent.sentAt! - 1
      })
    ).toThrow(expect.objectContaining({ code: "EVENT_INVALID" }));
    expect(() =>
      applyEvent(sent, {
        type: "reply",
        at: sent.lastEventAt + 1,
        receivedAt: sent.lastEventAt + 2
      })
    ).toThrow(expect.objectContaining({ code: "EVENT_INVALID" }));

    const grievance = applyEvent(onTimeReply, {
      type: "grievance_sent",
      at: onTimeReply.lastEventAt + 1,
      penaltyAcknowledged: true
    });
    const grievanceDeadline = grievance.grievanceSentAt! + 90 * 86400;
    const overdue = applyEvent(grievance, { type: "grievance_overdue", at: grievanceDeadline });
    const onTimeAnswer = applyEvent(overdue, {
      type: "grievance_answered",
      at: overdue.lastEventAt + 1,
      receivedAt: grievanceDeadline - 1
    });
    expect(onTimeAnswer).not.toHaveProperty("late");
    expect(
      applyEvent(overdue, {
        type: "grievance_answered",
        at: overdue.lastEventAt + 2,
        receivedAt: grievanceDeadline + 1
      })
    ).toMatchObject({ late: true });
  });

  it("matches the shared receivedAt state vectors", () => {
    for (const vector of rightsStateVectors) {
      const sent = applyEvent(initialRightsState(vector.sentAt), {
        type: "sent",
        at: vector.sentAt,
        replyDays: 7
      });
      const state =
        vector.noReplyAt === undefined
          ? sent
          : applyEvent(sent, { type: "no_reply", at: vector.noReplyAt });
      const apply = () =>
        applyEvent(state, {
          type: "reply",
          at: vector.at,
          receivedAt: vector.receivedAt
        });
      if (vector.expected.error !== undefined) {
        expect(apply).toThrow(expect.objectContaining({ code: vector.expected.error }));
      } else {
        const result = apply();
        expect(result.status).toBe(vector.expected.status);
        if (vector.expected.late === null) expect(result).not.toHaveProperty("late");
        else if (vector.expected.late !== undefined) expect(result.late).toBe(vector.expected.late);
      }
    }
  });

  it("prevents duplicate open requests for a company and type", () => {
    expect(canOpen([{ companyId: "c1", type: "access", status: "sent" }], "c1", "access")).toBe(
      false
    );
    expect(canOpen([{ companyId: "c1", type: "access", status: "closed" }], "c1", "access")).toBe(
      true
    );
  });
});

describe("Proof and email helpers", () => {
  it("builds strict Proof Core entries and commitments", () => {
    const salt = new Uint8Array(32);
    const raw = new TextEncoder().encode("mail");
    expect(messageCommitment(raw, salt)).toMatch(/^[0-9a-f]{64}$/u);
    expect(new TextDecoder().decode(rightsEntry("rights.sent", 10, "a".repeat(64)))).toBe(
      `{"c":"${"a".repeat(64)}","kind":"rights.sent","t":10,"v":1}`
    );
  });

  it("builds Gmail compose URLs and search queries", () => {
    const result = gmailComposeUrl({ to: "a@example.invalid", subject: "Hello", body: "A & B" });
    expect(result).toHaveProperty("url");
    if ("url" in result) {
      const url = new URL(result.url);
      expect(url.searchParams.get("body")).toBe("A & B");
    }
    expect(gmailComposeUrl({ to: "", subject: "", body: "x".repeat(8100) })).toEqual({
      tooLong: true
    });
    expect(sentMessageQuery("DPDP-ABCD-EFGH")).toBe('in:sent subject:"DPDP-ABCD-EFGH"');
  });
});
