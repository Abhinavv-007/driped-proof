import { RightsError } from "./errors.js";
import { parseRequestToken } from "./tokens.js";

export const TEMPLATE_VERSION = "1.0.0";
export const COMMENCEMENT = "2027-05-13T00:00:00+05:30";
export const COMMENCEMENT_UNIX_SECONDS = Date.parse(COMMENCEMENT) / 1000;

export type RightType =
  "access" | "correction" | "erasure" | "withdrawal" | "nomination" | "grievance";
export type TemplateMode = "courtesy" | "statutory";
export type IdentifierKind = "email" | "mobile" | "account_id";

export interface CorrectionField {
  field: string;
  current: string;
  corrected: string;
}

export interface RequestTemplateContext {
  companyName: string;
  identifier: { kind: IdentifierKind; value: string };
  userName: string;
  userEmail: string;
  token: string;
  sentAt: number;
  replyBy: number;
  mode: TemplateMode;
  corrections?: CorrectionField[];
  nomineeName?: string;
  relationship?: string;
  nomineeContact?: string;
  originalToken?: string;
  originalSentAt?: number;
}

export interface RenderedTemplate {
  subject: string;
  body: string;
}

const MAX_LENGTH = 500;
const CONTROL_CHARACTERS = /[\p{Cc}]/gu;

function clean(value: string, maximum = MAX_LENGTH): string {
  return value.replace(CONTROL_CHARACTERS, "").slice(0, maximum).trim();
}

function date(value: number): string {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new RightsError("Template dates must be Unix seconds", "TEMPLATE_DATE_INVALID");
  }
  const parsed = new Date(value * 1000);
  if (Number.isNaN(parsed.getTime())) {
    throw new RightsError("Template date is outside the supported range", "TEMPLATE_DATE_INVALID");
  }
  return parsed.toISOString();
}

function modeText(mode: TemplateMode): string {
  if (mode === "courtesy") {
    return `I am making this voluntary request ahead of commencement of the Digital Personal Data Protection Act, 2023. I ask that you consider it as a courtesy; this message does not assert that a statutory deadline is currently in force.`;
  }
  return `I am making this request under the Digital Personal Data Protection Act, 2023. Please respond by the date below.`;
}

function statutoryBasis(type: RightType): string {
  switch (type) {
    case "access":
      return "This request concerns the right of access under section 11.";
    case "correction":
      return "This request concerns correction of personal data under section 12.";
    case "erasure":
      return "This request concerns erasure of personal data under section 12.";
    case "withdrawal":
      return "This request concerns withdrawal of consent under section 6(4).";
    case "nomination":
      return "This request concerns nomination under section 14.";
    case "grievance":
      return "I am submitting a grievance under section 13(3) and Rule 14.";
  }
}

export function templateMode(
  nowSeconds = Math.floor(Date.now() / 1000),
  commencementSeconds = COMMENCEMENT_UNIX_SECONDS
): TemplateMode {
  return nowSeconds < commencementSeconds ? "courtesy" : "statutory";
}

export function renderTemplate(type: RightType, context: RequestTemplateContext): RenderedTemplate {
  const token = parseRequestToken(context.token);
  if (
    !["access", "correction", "erasure", "withdrawal", "nomination", "grievance"].includes(type)
  ) {
    throw new RightsError("Unknown rights request type", "TEMPLATE_TYPE_INVALID");
  }
  if (!["courtesy", "statutory"].includes(context.mode)) {
    throw new RightsError("Unknown template mode", "TEMPLATE_MODE_INVALID");
  }
  const companyName = clean(context.companyName, 200);
  const userName = clean(context.userName, 200);
  const userEmail = clean(context.userEmail, 320);
  const identifierValue = clean(context.identifier.value, 320);
  const identifierLabel = clean(context.identifier.kind, 32);
  const sentAt = date(context.sentAt);
  const replyBy = date(context.replyBy);
  if (companyName === "" || identifierValue === "") {
    throw new RightsError("Company and identifier are required", "TEMPLATE_CONTEXT_INVALID");
  }
  const lines = [
    `Hello ${userName || "Privacy Team"},`,
    "",
    modeText(context.mode),
    context.mode === "statutory"
      ? statutoryBasis(type)
      : `I am voluntarily asking you to consider my ${type} request before the Act commences.`,
    "",
    `I am writing to ${companyName} about the ${identifierLabel} identifier ${identifierValue}.`,
    `Request token: ${token}`,
    `Sent: ${sentAt}`,
    `Please respond by: ${replyBy}`
  ];
  if (type === "correction") {
    if (context.corrections === undefined || context.corrections.length === 0) {
      throw new RightsError(
        "Correction requests need at least one field",
        "CORRECTION_FIELDS_REQUIRED"
      );
    }
    lines.push("", "Requested corrections:");
    for (const item of context.corrections) {
      const field = clean(item.field, 200);
      const current = clean(item.current, 500);
      const corrected = clean(item.corrected, 500);
      if (field === "" || corrected === "") {
        throw new RightsError(
          "Correction field and corrected value are required",
          "CORRECTION_FIELD_INVALID"
        );
      }
      lines.push(`- ${field}: ${current || "(not supplied)"} → ${corrected}`);
    }
  }
  if (type === "nomination") {
    const nomineeName = clean(context.nomineeName ?? "", 200);
    const relationship = clean(context.relationship ?? "", 200);
    const nomineeContact = clean(context.nomineeContact ?? "", 320);
    if (nomineeName === "" || relationship === "" || nomineeContact === "") {
      throw new RightsError("Nomination details are incomplete", "NOMINATION_INVALID");
    }
    lines.push(
      "",
      `Nominee: ${nomineeName}`,
      `Relationship: ${relationship}`,
      `Contact: ${nomineeContact}`
    );
  }
  if (type === "grievance") {
    if (context.originalToken === undefined || context.originalSentAt === undefined) {
      throw new RightsError(
        "A grievance must reference the original request",
        "GRIEVANCE_ORIGINAL_REQUIRED"
      );
    }
    lines.push(
      "",
      `Original request token: ${parseRequestToken(context.originalToken)}`,
      `Original request sent: ${date(context.originalSentAt)}`
    );
  }
  lines.push("", `Regards,`, userName || "Data Principal", userEmail);
  return {
    subject: `${type[0]?.toUpperCase()}${type.slice(1)} request ${token}`,
    body: lines.join("\n")
  };
}
