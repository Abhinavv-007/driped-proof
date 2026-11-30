import { ProofError } from "@driped/proof";
import type { Visibility } from "./types.js";

export const HOST = "proof.abhnv.in";
export const ROOT_ORIGIN = `${HOST}/root`;
const TENANT_ID = /^[a-z0-9][a-z0-9-]{0,62}$/;

export function isCurrentOrigin(origin: string): boolean {
  return origin.startsWith(`${HOST}/`);
}

export interface ResolvedOrigin {
  origin: string;
  pathPrefix: string;
  resourcePath: string;
  visibility: Visibility;
}

export function originPath(origin: string): string {
  if (origin === `${HOST}/rights` || origin === `${HOST}/root`) {
    return origin.slice(HOST.length + 1);
  }
  if (!origin.startsWith(`${HOST}/`)) {
    throw new ProofError("Unsupported log origin", "INVALID_ORIGIN");
  }
  const remainder = origin.slice(HOST.length + 1);
  const match = /^(audit|app|ballot)\/([a-z0-9][a-z0-9-]{0,62})$/u.exec(remainder);
  if (match === null) throw new ProofError("Unsupported log origin", "INVALID_ORIGIN");
  return `${match[1]}/${match[2]}`;
}

export function originVisibility(origin: string): Visibility {
  const path = originPath(origin);
  if (path.startsWith("audit/")) return "private";
  return "public";
}

export function resolveOriginPath(pathname: string): ResolvedOrigin | null {
  if (!pathname.startsWith("/") || pathname.includes("%")) return null;
  const segments = pathname.slice(1).split("/");
  if (segments.some((segment) => segment.length === 0 || segment === "." || segment === "..")) {
    return null;
  }

  let pathPrefix: string;
  let resourceSegments: string[];
  if (segments[0] === "rights" || segments[0] === "root") {
    pathPrefix = segments[0];
    resourceSegments = segments.slice(1);
  } else if (
    (segments[0] === "audit" || segments[0] === "app" || segments[0] === "ballot") &&
    segments[1] !== undefined &&
    TENANT_ID.test(segments[1])
  ) {
    pathPrefix = `${segments[0]}/${segments[1]}`;
    resourceSegments = segments.slice(2);
  } else {
    return null;
  }

  const origin = `${HOST}/${pathPrefix}`;
  if (pathPrefix === "rights" || pathPrefix === "root") {
    if (segments[0] !== pathPrefix) return null;
  } else if (!TENANT_ID.test(pathPrefix.split("/")[1] ?? "")) {
    return null;
  }

  return {
    origin,
    pathPrefix,
    resourcePath: resourceSegments.join("/"),
    visibility: originVisibility(origin)
  };
}

export function validTenantId(value: string): boolean {
  return TENANT_ID.test(value);
}
