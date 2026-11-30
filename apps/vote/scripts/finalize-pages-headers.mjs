import process from "node:process";
import { readFile, rm, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { URL, fileURLToPath } from "node:url";
import { loadEnv } from "vite";

/**
 * @param {string} headers
 * @param {string} configuredBase
 * @param {string} turnstileSitekey
 * @param {string} basePath
 */
export function finalizePagesHeaders(
  headers,
  configuredBase = "https://ballot-api.abhnv.in",
  turnstileSitekey = "",
  basePath = "/"
) {
  const apiOrigin = new URL(configuredBase).origin;
  const normalizedBase = `/${basePath.replace(/^\/+|\/+$/g, "")}`;
  let finalized = headers.replaceAll("__BALLOT_API_ORIGIN__", apiOrigin);
  if (normalizedBase !== "/") {
    finalized = finalized.replace(/^\s*\/\*/m, `${normalizedBase}/*`);
  }
  if (turnstileSitekey.trim() !== "") {
    finalized = finalized
      .replace("script-src 'self';", "script-src 'self' https://challenges.cloudflare.com;")
      .replace(
        "frame-ancestors 'none';",
        "frame-ancestors 'none'; frame-src https://challenges.cloudflare.com;"
      )
      .replace("trusted-types glass-worker", "trusted-types glass-worker glass-turnstile");
  }
  return finalized;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const viteEnv = loadEnv(process.env.MODE ?? "production", process.cwd(), "VITE_");
  const configuredBase =
    process.env.VITE_BALLOT_API ?? viteEnv.VITE_BALLOT_API ?? "https://ballot-api.abhnv.in";
  const basePath = process.env.VITE_BASE_PATH ?? viteEnv.VITE_BASE_PATH ?? "/";
  const headersPath = resolve("dist/_headers");
  const headers = await readFile(headersPath, "utf8");
  await writeFile(
    headersPath,
    finalizePagesHeaders(
      headers,
      configuredBase,
      process.env.VITE_TURNSTILE_SITEKEY ?? viteEnv.VITE_TURNSTILE_SITEKEY ?? "",
      basePath
    )
  );
  if (basePath !== "/") {
    const normalizedBase = `/${basePath.replace(/^\/+|\/+$/g, "")}`;
    await writeFile(resolve("dist/_redirects"), `${normalizedBase}/*  ${normalizedBase}/index.html  200\n`);
    await rm(resolve("dist/.well-known/security.txt"), { force: true });
  }
}
