import type { RightsState } from "@driped/rights";

export type DeadlineKind =
  "reply_reminder" | "no_reply" | "grievance_reminder" | "grievance_overdue";

export interface DeadlineAction {
  kind: DeadlineKind;
  at: number;
  expectedStatus: RightsState["status"];
}

export function deadlineSchedule(state: RightsState): DeadlineAction[] {
  if (state.status === "sent" && state.replyBy !== undefined) {
    return [
      {
        kind: "reply_reminder",
        at: state.replyBy - 3 * 86400,
        expectedStatus: "sent"
      },
      { kind: "no_reply", at: state.replyBy, expectedStatus: "sent" }
    ];
  }
  if (state.status === "grievance_sent" && state.grievanceSentAt !== undefined) {
    return [
      {
        kind: "grievance_reminder",
        at: state.grievanceSentAt + 83 * 86400,
        expectedStatus: "grievance_sent"
      },
      {
        kind: "grievance_overdue",
        at: state.grievanceSentAt + 90 * 86400,
        expectedStatus: "grievance_sent"
      }
    ];
  }
  return [];
}

export async function runDeadlineSchedule(
  schedule: readonly DeadlineAction[],
  dependencies: {
    now: () => number;
    sleep: (seconds: number, action: DeadlineAction) => Promise<void>;
    read: () => Promise<RightsState | null>;
    fire: (action: DeadlineAction, state: RightsState) => Promise<void>;
  }
): Promise<void> {
  for (const action of schedule) {
    await dependencies.sleep(Math.max(0, action.at - dependencies.now()), action);
    const current = await dependencies.read();
    if (
      current === null ||
      current.status === "closed" ||
      current.status === "replied" ||
      current.status !== action.expectedStatus
    ) {
      return;
    }
    await dependencies.fire(action, current);
  }
}
