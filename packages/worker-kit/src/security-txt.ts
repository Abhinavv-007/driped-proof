import { buildPublicSecurityHeaders } from "./security.js";

const policy = "Policy: https://github.com/Abhinavv-007/driped-proof/blob/main/SECURITY.md";

export function securityTxtResponse(request: Request): Response {
  const canonical = new URL("/.well-known/security.txt", request.url).toString();
  const body = [
    "Contact: mailto:security@driped.in",
    "Expires: 2027-11-28T00:00:00.000Z",
    policy,
    "Preferred-Languages: en",
    `Canonical: ${canonical}`,
    ""
  ].join("\n");
  const headers = buildPublicSecurityHeaders(request);
  headers.set("content-type", "text/plain; charset=utf-8");
  return new Response(body, {
    headers
  });
}
