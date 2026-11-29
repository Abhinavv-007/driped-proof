import { isIP } from "node:net";

const userAgent = "DripedRightsCandidateCrawler/0.1 (+https://driped.in/)";
const delay = (milliseconds: number) =>
  new Promise<void>((resolve) => setTimeout(resolve, milliseconds));
let lastRequestAt = 0;

interface Candidate {
  page: string;
  emails: string[];
  forms: string[];
  status: "unverified";
  sourceUrl: string;
  aiNote?: string;
}

function publicHost(host: string): boolean {
  const value = host.toLowerCase();
  return (
    isIP(value) === 0 &&
    value !== "localhost" &&
    !value.endsWith(".localhost") &&
    !value.endsWith(".local") &&
    value.includes(".")
  );
}

async function fetchThrottled(url: URL): Promise<Response> {
  const wait = Math.max(0, 1000 - (Date.now() - lastRequestAt));
  if (wait > 0) await delay(wait);
  lastRequestAt = Date.now();
  return fetch(url, {
    headers: { "user-agent": userAgent, accept: "text/html,text/plain,*/*;q=0.2" },
    redirect: "manual"
  });
}

async function robotsAllowed(target: URL, cache: Map<string, string>): Promise<boolean> {
  const origin = target.origin;
  let robots = cache.get(origin);
  if (robots === undefined) {
    const response = await fetchThrottled(new URL("/robots.txt", origin));
    robots = response.ok ? await response.text() : "";
    cache.set(origin, robots);
  }
  let applies = false;
  const disallowed: string[] = [];
  for (const line of robots.split(/\r?\n/u)) {
    const [name, ...rest] = line.split(":", 2);
    if (name === undefined || rest.length === 0) continue;
    const key = name.trim().toLowerCase();
    const value = rest.join(":").trim();
    if (key === "user-agent") {
      applies = value === "*" || value.toLowerCase().includes("dripedrightscandidatecrawler");
    } else if (applies && key === "disallow" && value !== "") {
      disallowed.push(value);
    }
  }
  return !disallowed.some((path) => target.pathname.startsWith(path));
}

function extractCandidates(pageUrl: URL, html: string): Candidate {
  const emailCandidates = new Set<string>();
  for (const match of html.matchAll(/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/giu)) {
    const email = match[0];
    if (email === undefined) continue;
    const index = match.index ?? 0;
    const context = html.slice(Math.max(0, index - 180), index + email.length + 180);
    if (
      /(?:grievance.{0,80}officer|officer.{0,80}grievance|data protection officer|\bDPO\b)/iu.test(
        context
      )
    ) {
      emailCandidates.add(email);
    }
  }
  const emails = [...emailCandidates];
  const forms = new Set<string>();
  for (const match of html.matchAll(/<a\b[^>]*\bhref\s*=\s*["']([^"']+)["'][^>]*>/giu)) {
    const href = match[1];
    if (href === undefined || !/(privacy|rights|dpo|grievance|request)/iu.test(href)) continue;
    try {
      const candidate = new URL(href, pageUrl);
      if (candidate.protocol === "https:" && publicHost(candidate.hostname)) {
        forms.add(candidate.href);
      }
    } catch {
      continue;
    }
  }
  return {
    page: pageUrl.href,
    emails,
    forms: [...forms],
    status: "unverified",
    sourceUrl: pageUrl.href
  };
}

async function classifyWithWorkersAi(candidate: Candidate): Promise<string> {
  const accountId = process.env.CLOUDFLARE_ACCOUNT_ID;
  const token = process.env.CLOUDFLARE_API_TOKEN;
  if (!accountId || !token)
    throw new Error("--ai requires CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN");
  const response = await fetch(
    `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(accountId)}/ai/run/@cf/meta/llama-3-8b-instruct`,
    {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: JSON.stringify({
        messages: [
          {
            role: "system",
            content:
              "Summarize candidate privacy-request contacts for human review. Do not certify them."
          },
          { role: "user", content: JSON.stringify(candidate) }
        ]
      })
    }
  );
  if (!response.ok) throw new Error(`Workers AI returned HTTP ${response.status}`);
  const result: unknown = await response.json();
  return JSON.stringify(result);
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const useAi = args.includes("--ai");
  const urls = args.filter((arg) => arg !== "--ai" && !arg.startsWith("--out="));
  const out = args.find((arg) => arg.startsWith("--out="))?.slice(6);
  if (urls.length === 0)
    throw new Error(
      "Usage: node --experimental-strip-types scripts/crawl-directory.ts [--ai] [--out=file] <policy-url>..."
    );
  const robots = new Map<string, string>();
  const candidates: Candidate[] = [];
  for (const input of urls) {
    const url = new URL(input);
    if (url.protocol !== "https:" || !publicHost(url.hostname))
      throw new Error(`URL rejected: ${input}`);
    if (!(await robotsAllowed(url, robots))) continue;
    const response = await fetchThrottled(url);
    if (response.status >= 300 && response.status < 400) continue;
    if (!response.ok) continue;
    const html = await response.text();
    const candidate = extractCandidates(url, html);
    if (useAi) candidate.aiNote = await classifyWithWorkersAi(candidate);
    candidates.push(candidate);
  }
  const output = `${JSON.stringify(candidates, null, 2)}\n`;
  if (out !== undefined) {
    const { writeFile } = await import("node:fs/promises");
    await writeFile(out, output, { mode: 0o600 });
  } else {
    process.stdout.write(output);
  }
}

main().catch((error: unknown) => {
  process.stderr.write(`${error instanceof Error ? error.message : "crawler failed"}\n`);
  process.exitCode = 1;
});
