export interface SecurityHeaderOptions {
  publicCachePaths?: readonly string[];
}

export interface SecurityHeaderResult {
  allowedOrigin: boolean;
  headers: Headers;
}

export function buildSecurityHeaders(
  request: Request,
  allowedOrigins: ReadonlySet<string>,
  options: SecurityHeaderOptions = {}
): SecurityHeaderResult {
  const pathname = new URL(request.url).pathname;
  const origin = request.headers.get("origin");
  const headers = new Headers({
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "strict-transport-security": "max-age=63072000; includeSubDomains",
    "content-security-policy": "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    "x-frame-options": "DENY",
    vary: "Origin"
  });
  if (!options.publicCachePaths?.includes(pathname)) headers.set("cache-control", "no-store");
  if (origin !== null && !allowedOrigins.has(origin)) return { allowedOrigin: false, headers };
  if (origin !== null) {
    headers.set("access-control-allow-origin", origin);
    headers.set("access-control-allow-credentials", "true");
  }
  headers.set("access-control-allow-methods", "GET, POST, PUT, DELETE, OPTIONS");
  headers.set("access-control-allow-headers", "Authorization, Content-Type, X-Admin-Secret");
  headers.set("access-control-max-age", "86400");
  return { allowedOrigin: true, headers };
}

export function buildPublicSecurityHeaders(request: Request): Headers {
  const { headers } = buildSecurityHeaders(request, new Set());
  headers.delete("access-control-allow-credentials");
  headers.delete("access-control-allow-headers");
  headers.delete("access-control-max-age");
  headers.delete("vary");
  headers.set("access-control-allow-origin", "*");
  headers.set("access-control-allow-methods", "GET, HEAD");
  return headers;
}
