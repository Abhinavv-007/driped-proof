import { RightsError } from "./errors.js";
import type { RightType } from "./templates.js";

export type RightsStatus =
  | "draft"
  | "sent"
  | "replied"
  | "no_reply"
  | "grievance_sent"
  | "grievance_answered"
  | "grievance_overdue"
  | "board_ready"
  | "closed";

export interface RightsState {
  status: RightsStatus;
  createdAt: number;
  lastEventAt: number;
  requestType?: RightType;
  replyDays?: number;
  sentAt?: number;
  replyBy?: number;
  hasSentReceipt?: boolean;
  grievanceSentAt?: number;
  unsatisfactory?: boolean;
  late?: true;
  closedAt?: number;
}

export type RightsEvent =
  | { type: "sent" | "form_submitted"; at: number; replyDays?: number }
  | { type: "reply"; at: number; receivedAt?: number }
  | { type: "no_reply"; at: number }
  | { type: "grievance_sent"; at: number; penaltyAcknowledged?: boolean }
  | { type: "grievance_answered"; at: number; unsatisfactory?: boolean; receivedAt?: number }
  | { type: "grievance_overdue"; at: number }
  | { type: "board_ready"; at: number; penaltyAcknowledged?: boolean }
  | { type: "closed"; at: number };

export interface OpenRequest {
  companyId: string;
  type: RightType;
  status: RightsStatus;
}

export function initialRightsState(createdAt = 0, requestType?: RightType): RightsState {
  if (!Number.isSafeInteger(createdAt) || createdAt < 0) {
    throw new RightsError("Creation time must be Unix seconds", "TIMESTAMP_INVALID");
  }
  return {
    status: "draft",
    createdAt,
    lastEventAt: createdAt,
    ...(requestType === undefined ? {} : { requestType })
  };
}

function assertTimestamp(state: RightsState, at: number): void {
  if (!Number.isSafeInteger(at) || at < state.lastEventAt) {
    throw new RightsError(
      "Event timestamps must be monotonic Unix seconds",
      "TIMESTAMP_NON_MONOTONIC"
    );
  }
}

function grievanceDeadline(grievanceSentAt: number): number {
  return grievanceSentAt + 90 * 86400;
}

function assertReceivedAt(
  receivedAt: number | undefined,
  at: number,
  startAt: number | undefined
): void {
  if (
    receivedAt !== undefined &&
    (!Number.isSafeInteger(receivedAt) ||
      startAt === undefined ||
      receivedAt < startAt ||
      receivedAt > at)
  ) {
    throw new RightsError("Received time is invalid for this event", "EVENT_INVALID");
  }
}

function withLateness(state: RightsState, late: boolean | undefined): RightsState {
  if (late === undefined) return state;
  const result = { ...state };
  if (late) result.late = true;
  else delete result.late;
  return result;
}

export function applyEvent(state: RightsState, event: RightsEvent): RightsState {
  assertTimestamp(state, event.at);
  if (state.status === "closed") throw new RightsError("Request is closed", "REQUEST_CLOSED");
  if (event.type === "closed") {
    if (state.status === "draft")
      throw new RightsError("Draft requests cannot be closed", "EVENT_INVALID");
    return { ...state, status: "closed", lastEventAt: event.at, closedAt: event.at };
  }
  if (event.type === "sent" || event.type === "form_submitted") {
    if (state.status !== "draft") throw new RightsError("Only drafts can be sent", "EVENT_INVALID");
    const replyDays = event.replyDays ?? 30;
    if (!Number.isSafeInteger(replyDays) || replyDays < 7 || replyDays > 90) {
      throw new RightsError("Reply period must be between 7 and 90 days", "REPLY_DAYS_INVALID");
    }
    return {
      ...state,
      status: "sent",
      lastEventAt: event.at,
      sentAt: event.at,
      replyDays,
      replyBy: event.at + replyDays * 86400,
      hasSentReceipt: true
    };
  }
  if (event.type === "reply") {
    if (state.status !== "sent" && state.status !== "no_reply")
      throw new RightsError("Only sent requests can be answered", "EVENT_INVALID");
    assertReceivedAt(event.receivedAt, event.at, state.sentAt);
    if (event.receivedAt !== undefined && state.replyBy === undefined) {
      throw new RightsError("Reply deadline is unavailable", "EVENT_INVALID");
    }
    const nextState: RightsState = {
      ...state,
      status: "replied",
      lastEventAt: event.at,
      ...(state.status === "no_reply" && event.receivedAt === undefined
        ? { late: true as const }
        : {})
    };
    return withLateness(
      nextState,
      event.receivedAt === undefined
        ? state.status === "no_reply"
          ? true
          : undefined
        : event.receivedAt > (state.replyBy as number)
    );
  }
  if (event.type === "no_reply") {
    if (state.status !== "sent" || state.replyBy === undefined || event.at < state.replyBy) {
      throw new RightsError("The reply deadline has not passed", "DEADLINE_NOT_REACHED");
    }
    return { ...state, status: "no_reply", lastEventAt: event.at };
  }
  if (event.type === "grievance_sent") {
    if (state.status !== "replied" && state.status !== "no_reply") {
      throw new RightsError(
        "A grievance requires a prior request response window",
        "EVENT_INVALID"
      );
    }
    if (state.hasSentReceipt !== true) {
      throw new RightsError("A grievance requires a sent receipt", "SENT_RECEIPT_REQUIRED");
    }
    if (event.penaltyAcknowledged !== true) {
      throw new RightsError("A penalty acknowledgement is required", "PENALTY_ACK_REQUIRED");
    }
    return {
      ...state,
      status: "grievance_sent",
      lastEventAt: event.at,
      grievanceSentAt: event.at
    };
  }
  if (event.type === "grievance_answered") {
    if (state.status !== "grievance_sent" && state.status !== "grievance_overdue")
      throw new RightsError("No grievance is pending", "EVENT_INVALID");
    assertReceivedAt(event.receivedAt, event.at, state.grievanceSentAt);
    if (event.receivedAt !== undefined && state.grievanceSentAt === undefined) {
      throw new RightsError("Grievance deadline is unavailable", "EVENT_INVALID");
    }
    const nextState: RightsState = {
      ...state,
      status: "grievance_answered",
      lastEventAt: event.at,
      unsatisfactory: event.unsatisfactory === true,
      ...(state.status === "grievance_overdue" && event.receivedAt === undefined
        ? { late: true as const }
        : {})
    };
    return withLateness(
      nextState,
      event.receivedAt === undefined
        ? state.status === "grievance_overdue"
          ? true
          : undefined
        : event.receivedAt > grievanceDeadline(state.grievanceSentAt as number)
    );
  }
  if (event.type === "grievance_overdue") {
    if (
      state.status !== "grievance_sent" ||
      state.grievanceSentAt === undefined ||
      event.at < grievanceDeadline(state.grievanceSentAt)
    ) {
      throw new RightsError("The grievance deadline has not passed", "DEADLINE_NOT_REACHED");
    }
    return { ...state, status: "grievance_overdue", lastEventAt: event.at };
  }
  if (event.type === "board_ready") {
    if (
      (state.status !== "grievance_overdue" &&
        !(state.status === "grievance_answered" && state.unsatisfactory === true)) ||
      event.penaltyAcknowledged !== true
    ) {
      throw new RightsError("Board pack eligibility requirements are not met", "BOARD_NOT_READY");
    }
    return { ...state, status: "board_ready", lastEventAt: event.at };
  }
  throw new RightsError("Unsupported rights event", "EVENT_INVALID");
}

export function canOpen(
  openRequests: readonly OpenRequest[],
  companyId: string,
  type: RightType
): boolean {
  return !openRequests.some(
    (request) =>
      request.companyId === companyId && request.type === type && request.status !== "closed"
  );
}
