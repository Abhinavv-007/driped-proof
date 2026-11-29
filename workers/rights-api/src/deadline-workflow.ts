import { WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep } from "cloudflare:workers";
import { applyEvent } from "@driped/rights";
import { commitDeadlineEvent, deleteSubscription, getRequest, listSubscriptions } from "./data.js";
import { deadlineSchedule, runDeadlineSchedule, type DeadlineAction } from "./deadlines.js";
import type { Env, WorkflowParams } from "./types.js";
import { sendWebPush } from "./web-push.js";

async function notifyUser(
  env: Env,
  userId: string,
  requestId: string,
  action: DeadlineAction
): Promise<void> {
  if (!env.VAPID_PUBLIC_KEY || !env.VAPID_PRIVATE_KEY || !env.VAPID_SUBJECT) return;
  const copy: Record<DeadlineAction["kind"], { title: string; body: string }> = {
    reply_reminder: {
      title: "Response deadline approaching",
      body: "A rights request is due for a response in three days."
    },
    no_reply: {
      title: "Response window ended",
      body: "No reply yet — you can file a grievance."
    },
    grievance_reminder: {
      title: "Grievance window approaching",
      body: "A grievance response window is due in seven days."
    },
    grievance_overdue: {
      title: "Board pack ready",
      body: "A grievance response window has passed. Review the request before preparing a Board pack."
    }
  };
  const message = copy[action.kind];
  const subscriptions = await listSubscriptions(userId, env.DB);
  await Promise.all(
    subscriptions.map(async (subscription) => {
      try {
        const response = await sendWebPush(
          subscription.endpoint,
          subscription,
          { ...message, requestId },
          env
        );
        if (response.status === 404 || response.status === 410) {
          await deleteSubscription(userId, subscription.endpoint, env.DB);
        }
      } catch {
        return;
      }
    })
  );
}

export class DeadlineWorkflow extends WorkflowEntrypoint<Env, WorkflowParams> {
  async run(event: Readonly<WorkflowEvent<WorkflowParams>>, step: WorkflowStep): Promise<void> {
    const { requestId, userId } = event.payload;
    const initial = await getRequest(userId, requestId, this.env.DB);
    if (initial === null) return;
    const schedule = deadlineSchedule(initial.state);
    await runDeadlineSchedule(schedule, {
      now: () => Math.floor(Date.now() / 1000),
      sleep: async (seconds, action) => {
        if (seconds > 0) await step.sleep(`wait-${action.kind}`, `${seconds} seconds`);
      },
      read: async () => (await getRequest(userId, requestId, this.env.DB))?.state ?? null,
      fire: async (action) => {
        await step.do(`deadline-${action.kind}`, async () => {
          const current = await getRequest(userId, requestId, this.env.DB);
          if (
            current === null ||
            current.state.status === "closed" ||
            current.state.status === "replied" ||
            current.state.status !== action.expectedStatus
          ) {
            return false;
          }
          if (action.kind === "no_reply" || action.kind === "grievance_overdue") {
            const next = applyEvent(
              current.state,
              action.kind === "no_reply"
                ? { type: "no_reply", at: action.at }
                : { type: "grievance_overdue", at: action.at }
            );
            const committed = await commitDeadlineEvent(
              userId,
              requestId,
              action.kind,
              action.at,
              action.expectedStatus,
              current.version,
              next,
              Math.floor(Date.now() / 1000),
              this.env.DB
            );
            if (!committed) return false;
          }
          await notifyUser(this.env, userId, requestId, action);
          return true;
        });
      }
    });
  }
}
