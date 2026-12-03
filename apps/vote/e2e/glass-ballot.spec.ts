import { mkdir, readFile } from "node:fs/promises";
import { Buffer } from "node:buffer";
import { resolve } from "node:path";
import { expect, test, type Page, type Route } from "@playwright/test";
import { chunkCredentialKeys } from "../src/credential-chunks";
import type { BallotManifest } from "../src/model";

const id = "garden-vote-2026";
const origin = `proof.abhnv.in/ballot/${id}`;
const appBasePath = (process.env.VITE_BASE_PATH ?? "/").replace(/\/+$/u, "");
const organizerPath = `${appBasePath}/organize`;
const previewOrigin = `http://127.0.0.1:${process.env.PLAYWRIGHT_PREVIEW_PORT ?? "4173"}`;
const apiOrigin = `http://127.0.0.1:${process.env.PLAYWRIGHT_API_PORT ?? "8787"}`;
const secret = "A".repeat(43);
const tracker = Array.from({ length: 13 }, () => "ABCD").join(" ");
const turnstileConfigured = Boolean(process.env.VITE_TURNSTILE_SITEKEY?.trim());
const now = Math.floor(Date.now() / 1000);
const manifest: BallotManifest = {
  v: 1,
  id,
  title: "Community Assembly",
  org: "The Garden",
  questions: [
    {
      id: "chair",
      title: "Who should lead the next chapter?",
      min: 1,
      max: 1,
      options: [
        { id: "option-a", label: "Avery Chen" },
        { id: "option-b", label: "Jordan Ellis" },
        { id: "option-c", label: "Sam Rivera" }
      ]
    }
  ],
  opens: now - 60,
  closes: now + 3600,
  trustees: { n: 3, k: 2 },
  trusteeNames: ["Ada", "Grace", "Katherine"],
  voters: 3,
  clientBundleHash: "a".repeat(64)
};
const receipt = {
  v: 1,
  origin,
  index: 5,
  entry: "leaf",
  checkpoint: "signed-checkpoint",
  proof: []
};
const board = [
  { index: 0, kind: "ballot.manifest", t: now - 120, body: manifest },
  ...manifest.trusteeNames.map((_, index) => ({
    index: index + 1,
    kind: "ballot.trustee-commit",
    t: now - 100 + index,
    body: { index: index + 1, K: "aa", E: ["bb"], pok: { u: "cc", c: "dd", r: "ee" } }
  })),
  { index: 4, kind: "ballot.open", t: now - 60, body: { election: id } },
  {
    index: 5,
    kind: "ballot.cast",
    t: now - 30,
    body: { credential: "bb", prev: "", signature: "cc" }
  },
  {
    index: 6,
    kind: "ballot.result",
    t: now,
    body: {
      counted: 1,
      trustees: [1, 2],
      totals: { chair: { "option-a": 1, "option-b": 0, "option-c": 0 } }
    }
  }
];
const token = "B".repeat(43);

function voterPublicKey(voter: number): string {
  return voter.toString(16).padStart(64, "0");
}

function voterSecret(voter: number): string {
  return String(voter).padStart(43, "0");
}

function voterCsv(election: string, voters: number): string {
  return [
    '"voter","credential","private_link"',
    ...Array.from({ length: voters }, (_, index) => {
      const voter = index + 1;
      return [
        String(voter),
        voterPublicKey(voter),
        `https://vote.example/e/${election}/vote#c=${voterSecret(voter)}`
      ]
        .map((value) => `"${value.replace(/"/g, '""')}"`)
        .join(",");
    })
  ].join("\r\n");
}

test("serves the deployment Content Security Policy", async ({ page }) => {
  const response = await page.goto("/");
  const policy = response?.headers()["content-security-policy"] ?? "";
  expect(policy).toContain("trusted-types glass-worker");
  expect(policy).toContain(`connect-src 'self' ${apiOrigin}`);
  if (turnstileConfigured) {
    expect(policy).toContain("script-src 'self' https://challenges.cloudflare.com");
    expect(policy).toContain("frame-src https://challenges.cloudflare.com");
    expect(policy).toContain("trusted-types glass-worker glass-turnstile");
  } else {
    expect(policy).not.toContain("challenges.cloudflare.com");
  }
});

test("subpath routes survive deep-link reloads", async ({ page }) => {
  const redirects = await readFile(resolve("dist-host/_redirects"), "utf8");
  const headers = await readFile(resolve("dist-host/_headers"), "utf8");
  expect(redirects).toBe(
    [
      "/glass-ballot/organize  /glass-ballot/  200",
      "/glass-ballot/trustee/*  /glass-ballot/  200",
      "/glass-ballot/e/*  /glass-ballot/  200",
      ""
    ].join("\n")
  );
  expect(headers).toContain(
    [
      "/glass-ballot/*",
      "! Content-Security-Policy",
      "! Strict-Transport-Security",
      "! X-Content-Type-Options",
      "! Referrer-Policy",
      "! Permissions-Policy",
      "! Cross-Origin-Opener-Policy"
    ].join("\n")
  );
  expect(headers.startsWith("/glass-ballot/*\n! Content-Security-Policy\n")).toBe(true);
  await expect(readFile(resolve("dist/_headers"))).rejects.toMatchObject({ code: "ENOENT" });
  await expect(readFile(resolve("dist/_redirects"))).rejects.toMatchObject({ code: "ENOENT" });
  await expect(readFile(resolve("dist/.well-known/security.txt"))).rejects.toMatchObject({
    code: "ENOENT"
  });
  const html = await readFile(resolve("dist/index.html"), "utf8");
  const javascriptAsset = /<script[^>]+src="([^"]+\.js)"/u.exec(html)?.[1];
  expect(javascriptAsset).toBeDefined();
  const assetResponse = await page.request.get(new URL(javascriptAsset!, previewOrigin).href);
  expect(assetResponse.status()).toBe(200);
  expect(assetResponse.headers()["content-type"]).toContain("javascript");
  expect(
    (
      await page.request.get(new URL("/glass-ballot/assets/missing.js", previewOrigin).href)
    ).status()
  ).toBe(404);

  await installMocks(page, { value: "ready" });
  for (const path of [
    "/glass-ballot/",
    "/glass-ballot/organize",
    `/glass-ballot/e/${id}`,
    `/glass-ballot/e/${id}/vote`
  ]) {
    const response = await page.goto(path);
    expect(response?.status()).toBe(200);
    expect(new URL(page.url()).pathname).toBe(path);
    await expect(page.locator("h1").first()).toBeVisible();
    const reload = await page.reload();
    expect(reload?.status()).toBe(200);
    expect(new URL(page.url()).pathname).toBe(path);
    await expect(page.locator("h1").first()).toBeVisible();
  }
});

async function capture(page: Page, name: string): Promise<void> {
  const directory = resolve("e2e/screenshots");
  await mkdir(directory, { recursive: true });
  await page.screenshot({
    path: resolve(directory, `${name}.png`),
    fullPage: true,
    animations: "disabled"
  });
}

async function installMocks(
  page: Page,
  status: { value: string },
  progress?: {
    chunks: number;
    totalChunks: number;
    credentials: number;
    voters?: number;
    uploadedChunks?: string[][];
  }
): Promise<void> {
  if (turnstileConfigured) {
    await page.addInitScript(() => {
      const windowWithTurnstile = window as unknown as {
        turnstile: {
          render(container: HTMLElement, options: { callback: (token: string) => void }): string;
          remove(widgetId: string): void;
        };
      };
      windowWithTurnstile.turnstile = {
        render: (_container, options) => {
          window.setTimeout(() => options.callback("e2e-turnstile-token"), 0);
          return "e2e-turnstile";
        },
        remove: () => undefined
      };
    });
  }
  await page.addInitScript(() => {
    const publicKeyForVoter = (voter: number) => voter.toString(16).padStart(64, "0");
    class LocalWorker {
      listeners = new Map<string, Array<(event: MessageEvent) => void>>();
      addEventListener(type: string, listener: (event: MessageEvent) => void) {
        this.listeners.set(type, [...(this.listeners.get(type) ?? []), listener]);
      }
      terminate() {}
      postMessage(message: { id: number; method: string; payload: Record<string, unknown> }) {
        const response = (() => {
          switch (message.method) {
            case "manifest.validate":
              return true;
            case "credential.publicKey": {
              const voter = Number(message.payload.secret);
              return Number.isSafeInteger(voter) && voter > 0
                ? publicKeyForVoter(voter)
                : "b".repeat(64);
            }
            case "credentials.generate":
              return Array.from({ length: Number(message.payload.count) }, (_, index) => ({
                publicKey: (index + 1).toString(16).padStart(64, "0"),
                secret: String(index + 1).padStart(43, "0")
              }));
            case "trustee.create":
              return { handle: "trustee-handle", commit: { index: message.payload.index } };
            case "trustee.backup":
              return { v: 2, salt: "aa", nonce: "bb", ciphertext: "cc" };
            case "trustee.restore":
              return {
                handle: "trustee-restored",
                index: message.payload.index,
                commit: { index: message.payload.index }
              };
            case "trustee.shares":
              return { index: 1, shares: [] };
            case "trustee.finishShares":
              return { index: 1, ready: true };
            case "trustee.partial":
              return { index: 1, shares: [] };
            case "ballot.create":
              return {
                ballot: { credential: "b".repeat(64), prev: "", signature: "cc", options: [] },
                reveal: [{ q: "chair", choices: [{ o: "option-a", randomness: "00", value: 1 }] }]
              };
            case "ballot.verifyReveal":
              return true;
            case "tracker.verify":
              return { ok: true };
            case "checkpoint.inspect":
              return {
                origin,
                size: "7",
                root: "a".repeat(64),
                cosigners: 0
              };
            case "bundle.verify":
              return {
                ok: true,
                errors: [],
                totals: { chair: { "option-a": 1, "option-b": 0, "option-c": 0 } }
              };
            default:
              return true;
          }
        })();
        if (message.method === "ballot.create") {
          const progress = {
            kind: "progress",
            id: message.id,
            progress: { completed: 2, total: 3, question: "chair", option: "Avery Chen" }
          };
          for (const listener of this.listeners.get("message") ?? [])
            listener(new MessageEvent("message", { data: progress }));
        }
        window.setTimeout(
          () => {
            const reply = { id: message.id, ok: true, value: response };
            for (const listener of this.listeners.get("message") ?? [])
              listener(new MessageEvent("message", { data: reply }));
          },
          message.method === "ballot.create"
            ? 650
            : message.method === "credential.publicKey"
              ? 0
              : 15
        );
      }
    }
    Object.defineProperty(window, "Worker", { configurable: true, value: LocalWorker });
  });

  let uploadedCredentialChunks =
    progress?.uploadedChunks ??
    Array.from({ length: progress?.chunks ?? 0 }, (_, index) => ({
      chunk: index,
      of: progress?.totalChunks ?? 1,
      keys: index === 0 ? ["b".repeat(64)] : ["c".repeat(64)]
    }));
  let uploadedCredentialCount = progress?.credentials ?? 3;
  await page.route("**/v1/elections**", async (route: Route) => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    const headers = {
      "access-control-allow-origin": previewOrigin,
      "access-control-allow-headers": "authorization,content-type",
      "access-control-allow-methods": "GET,POST,OPTIONS"
    };
    if (request.method() === "OPTIONS") return route.fulfill({ status: 204, headers });
    const summary = {
      manifest:
        progress?.voters === undefined ? manifest : { ...manifest, voters: progress.voters },
      status: status.value,
      counts: {
        trusteeCommits: 3,
        trusteeShares: 3,
        credentialChunks: progress === undefined ? 1 : uploadedCredentialChunks.length,
        credentials: progress === undefined ? 3 : uploadedCredentialCount,
        casts: 1,
        partialDecryptions: 2
      },
      checkpoint: "signed-checkpoint",
      origin,
      verifierKey: "a".repeat(64),
      logPending: false
    };
    const boardEntries = [
      ...board,
      ...uploadedCredentialChunks.map((body, index) => ({
        index: 7 + index,
        kind: "ballot.credentials",
        t: now,
        body: Array.isArray(body)
          ? { chunk: index, of: progress?.totalChunks ?? 1, keys: body }
          : body
      }))
    ];
    if (path === "/v1/elections") {
      const body = request.postDataJSON() as Record<string, unknown>;
      if (turnstileConfigured) {
        expect(body["cf-turnstile-response"]).toBe("e2e-turnstile-token");
      } else {
        expect(body).not.toHaveProperty("cf-turnstile-response");
      }
      return route.fulfill({
        status: 201,
        headers,
        json: {
          organizerToken: token,
          trusteeTokens: [token, token, token],
          credentialToken: token
        }
      });
    }
    if (path.endsWith("/board")) {
      const from = Number(url.searchParams.get("from") ?? 0);
      const limit = Number(url.searchParams.get("limit") ?? 200);
      return route.fulfill({
        status: 200,
        headers,
        json: boardEntries.filter((entry) => entry.index >= from).slice(0, limit)
      });
    }
    if (path.endsWith("/export"))
      return route.fulfill({
        status: 200,
        headers,
        json: { v: 1, origin, checkpoint: "signed-checkpoint", entries: [] }
      });
    if (path.endsWith("/aggregates")) return route.fulfill({ status: 200, headers, json: [] });
    if (path.includes("/entries/") && path.endsWith("/receipt")) {
      const index = Number(path.split("/").at(-2));
      return route.fulfill({
        status: 200,
        headers,
        json: { index, receipt: { ...receipt, index } }
      });
    }
    if (path.endsWith("/last"))
      return route.fulfill({ status: 200, headers, json: { lastTracker: "" } });
    if (path.includes("/ballots/"))
      return route.fulfill({ status: 200, headers, json: { index: 5, receipt } });
    if (request.method() === "POST" && path.endsWith("/cast"))
      return route.fulfill({
        status: 200,
        headers,
        json: { index: 5, receipt, tracker, checkpoint: "signed-checkpoint" }
      });
    if (path.endsWith("/summary")) return route.fulfill({ status: 200, headers, json: summary });
    if (path === `/v1/elections/${id}`)
      return route.fulfill({ status: 200, headers, json: summary });
    if (request.method() === "POST" && path.endsWith("/credentials")) {
      const body = request.postDataJSON() as { chunk: number; of: number; keys: string[] };
      expect(body.chunk).toBe(uploadedCredentialChunks.length);
      expect(body.of).toBe(progress?.totalChunks ?? 1);
      uploadedCredentialChunks = [...uploadedCredentialChunks, body.keys];
      uploadedCredentialCount += body.keys.length;
      return route.fulfill({ status: 200, headers, json: { index: 7, receipt } });
    }
    if (request.method() === "POST" && path.endsWith("/open")) {
      status.value = "open";
      return route.fulfill({ status: 200, headers, json: { index: 7, receipt } });
    }
    if (request.method() === "POST")
      return route.fulfill({ status: 200, headers, json: { index: 7, receipt } });
    return route.fulfill({ status: 404, headers, json: { error: "not_found" } });
  });
}

test("renders the Turnstile widget only when configured", async ({ page }) => {
  await installMocks(page, { value: "setup" });
  await page.goto("/organize");
  const widget = page.locator(".turnstile-widget");
  if (turnstileConfigured) {
    await expect(widget).toBeVisible();
    await expect(page.getByRole("button", { name: /Validate & create/ })).toBeEnabled();
  } else {
    await expect(widget).toHaveCount(0);
  }
});

test("renders and toggles the theme when browser storage is blocked", async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(window, "localStorage", {
      configurable: true,
      get() {
        throw new Error("local storage is blocked");
      }
    });
    Object.defineProperty(window, "sessionStorage", {
      configurable: true,
      get() {
        throw new Error("session storage is blocked");
      }
    });
  });
  await installMocks(page, { value: "open" });

  await page.goto("/");
  await expect(page.getByRole("heading", { name: /Count in private/ })).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.getByRole("button", { name: "Switch to light mode" }).click();
  await expect(page.getByRole("button", { name: "Switch to dark mode" })).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");

  await page.goto(`/e/${id}`);
  await expect(page.getByRole("heading", { name: "Live board" })).toBeVisible();
});

test("resumes organizer controls from a validated access kit", async ({ page }) => {
  await installMocks(page, { value: "open" });
  await page.goto(organizerPath);
  const accessKit = JSON.stringify({
    election: id,
    organizerToken: token,
    trusteeTokens: [token, token, token],
    credentialToken: token
  });
  await page.getByLabel("Access kit JSON").setInputFiles({
    name: "organizer-kit.json",
    mimeType: "application/json",
    buffer: Buffer.from(accessKit)
  });
  await expect(page.getByRole("heading", { name: /All rules are public/ })).toBeVisible();
  await expect(page.getByRole("button", { name: "Force close election" })).toBeVisible();
  const publicLink = page.getByRole("link", { name: /View public election page/ });
  await expect(publicLink).toHaveAttribute("href", `${appBasePath}/e/${id}`);
  await expect(publicLink).toHaveAttribute("target", "_blank");
  await expect(publicLink).toHaveAttribute("rel", "noopener noreferrer");

  await page.reload();
  await expect(page.getByRole("button", { name: "Force close election" })).toBeVisible();
});

test("restores credential upload progress from the public board", async ({ page }) => {
  await installMocks(page, { value: "setup" }, { chunks: 1, totalChunks: 2, credentials: 1 });
  await page.goto("/organize");
  const accessKit = JSON.stringify({
    election: id,
    organizerToken: token,
    trusteeTokens: [token, token, token],
    credentialToken: token
  });
  await page.getByLabel("Access kit JSON").setInputFiles({
    name: "organizer-kit.json",
    mimeType: "application/json",
    buffer: Buffer.from(accessKit)
  });
  await expect(page.getByText("1 / 2", { exact: true })).toBeVisible();
  await expect(page.getByText("1 / 3 public keys", { exact: true })).toBeVisible();

  await page.reload();
  await expect(page.getByText("1 / 2", { exact: true })).toBeVisible();
  await expect(page.getByText("1 / 3 public keys", { exact: true })).toBeVisible();
});

test("reloads a partial credential upload, resumes from voters.csv, and opens", async ({
  page
}) => {
  test.setTimeout(120_000);
  const voters = 920;
  const allKeys = Array.from({ length: voters }, (_, index) => voterPublicKey(index + 1));
  const chunks = chunkCredentialKeys(allKeys, voters);
  const firstChunk = chunks[0];
  expect(firstChunk).toBeDefined();
  expect(chunks.length).toBeGreaterThan(1);
  if (firstChunk === undefined) throw new Error("Expected a first credential chunk");

  await installMocks(
    page,
    { value: "setup" },
    {
      chunks: 1,
      totalChunks: chunks.length,
      credentials: firstChunk.length,
      voters,
      uploadedChunks: [firstChunk]
    }
  );
  await page.goto("/organize");
  const accessKit = JSON.stringify({
    election: id,
    organizerToken: token,
    trusteeTokens: [token, token, token],
    credentialToken: token
  });
  const accessKitFile = {
    name: "organizer-kit.json",
    mimeType: "application/json",
    buffer: Buffer.from(accessKit)
  };
  await page.getByLabel("Access kit JSON").setInputFiles(accessKitFile);
  await expect(page.getByRole("button", { name: "Load voters.csv to resume" })).toBeVisible();
  await page.reload();
  await expect(
    page.getByText(/Re-upload the access kit to continue credential setup/)
  ).toBeVisible();
  await page.getByLabel("Access kit JSON").setInputFiles(accessKitFile);
  await expect(page.getByRole("button", { name: "Load voters.csv to resume" })).toBeVisible();

  await page.getByLabel("Voters CSV").setInputFiles({
    name: "voters.csv",
    mimeType: "text/csv",
    buffer: Buffer.from(voterCsv(id, voters))
  });
  await expect(page.getByText(/Voters file verified against the uploaded credentials/)).toBeVisible(
    { timeout: 15_000 }
  );
  await page.getByRole("button", { name: "Resume upload" }).click();
  await expect(page.getByText(`${voters} / ${voters} public keys`, { exact: true })).toBeVisible();
  await page.getByRole("button", { name: /Prepare to open/ }).click();
  await page.getByRole("button", { name: "Open election" }).click();
  await expect(page.getByRole("button", { name: "Force close election" })).toBeVisible();
});

test("reloads before the first credential upload and resumes from the downloaded voters.csv", async ({
  page
}) => {
  await installMocks(
    page,
    { value: "setup" },
    { chunks: 0, totalChunks: 1, credentials: 0, voters: 3, uploadedChunks: [] }
  );
  await page.goto("/organize");
  const accessKit = JSON.stringify({
    election: id,
    organizerToken: token,
    trusteeTokens: [token, token, token],
    credentialToken: token
  });
  const accessKitFile = {
    name: "organizer-kit.json",
    mimeType: "application/json",
    buffer: Buffer.from(accessKit)
  };
  await page.getByLabel("Access kit JSON").setInputFiles(accessKitFile);
  await page.getByRole("button", { name: "Generate voter keys" }).click();
  await expect(page.getByRole("button", { name: "Credentials generated" })).toBeVisible();
  const downloadPromise = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download voters.csv" }).click();
  const download = await downloadPromise;
  const downloadedPath = await download.path();
  if (downloadedPath === null) throw new Error("The voters.csv download did not produce a file");
  const csv = await readFile(downloadedPath);

  await page.reload();
  await page.getByLabel("Access kit JSON").setInputFiles(accessKitFile);
  await expect(page.getByRole("button", { name: "Load voters.csv to resume" })).toBeVisible();
  await page.getByLabel("Voters CSV").setInputFiles({
    name: "voters.csv",
    mimeType: "text/csv",
    buffer: csv
  });
  await expect(
    page.getByText(/Voters file verified against the uploaded credentials/)
  ).toBeVisible();
  await page.getByRole("button", { name: "Upload public keys" }).click();
  await expect(page.getByText("3 / 3 public keys", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: /Prepare to open/ }).click();
  await page.getByRole("button", { name: "Open election" }).click();
  await expect(page.getByRole("button", { name: "Force close election" })).toBeVisible();
});

test("keeps the access kit visible when saving the organizer token fails", async ({ page }) => {
  await page.addInitScript(() => {
    const sessionStorage = window.sessionStorage;
    const getItem = Storage.prototype.getItem;
    const setItem = Storage.prototype.setItem;
    const removeItem = Storage.prototype.removeItem;
    Storage.prototype.getItem = function (key) {
      if (this === sessionStorage) throw new Error("session storage unavailable");
      return getItem.call(this, key);
    };
    Storage.prototype.setItem = function (key, value) {
      if (this === sessionStorage) throw new Error("session storage unavailable");
      setItem.call(this, key, value);
    };
    Storage.prototype.removeItem = function (key) {
      if (this === sessionStorage) throw new Error("session storage unavailable");
      removeItem.call(this, key);
    };
  });
  await installMocks(page, { value: "setup" });
  await page.goto("/organize");
  const create = page.getByRole("button", { name: /Validate & create/ });
  await expect(create).toBeEnabled();
  await create.click();
  await expect(page.getByText("ONE-TIME ACCESS KIT")).toBeVisible();
  await expect(page.getByRole("button", { name: "Download access kit" })).toBeVisible();
  await expect(
    page.getByText("Couldn't save progress in this tab — keep the access kit download safe")
  ).toBeVisible();
});

test("confirms starting a new election, clears credentials, and keeps resume available", async ({
  page
}) => {
  await installMocks(page, { value: "setup" }, { chunks: 0, totalChunks: 0, credentials: 0 });
  await page.goto("/organize");
  await page.getByLabel("Access kit JSON").setInputFiles({
    name: "organizer-kit.json",
    mimeType: "application/json",
    buffer: Buffer.from(
      JSON.stringify({
        election: id,
        organizerToken: token,
        trusteeTokens: [token, token, token],
        credentialToken: token
      })
    )
  });
  await page.getByRole("button", { name: "Generate voter keys" }).click();
  await expect(page.getByRole("button", { name: "Credentials generated" })).toBeVisible();
  await page.getByRole("button", { name: "← Access kit" }).click();
  await expect(page.getByRole("button", { name: "Start a new election" })).toBeVisible();
  const dialogPromise = page.waitForEvent("dialog").then(async (dialog) => {
    expect(dialog.message()).toContain("already saved the current access kit");
    await dialog.accept();
  });
  await page.getByRole("button", { name: "Start a new election" }).click();
  await dialogPromise;
  await expect(page.getByLabel("Election ID")).toHaveValue(/^election-/u);
  const resetAt = Date.now();
  const opens = Date.parse(await page.getByLabel("Opens").inputValue());
  const closes = Date.parse(await page.getByLabel("Closes").inputValue());
  expect(opens).toBeGreaterThanOrEqual(resetAt - 60_000);
  expect(opens).toBeLessThan(resetAt + 60_000);
  expect(closes).toBeGreaterThan(resetAt + 6 * 24 * 60 * 60_000);
  await expect(page.getByRole("button", { name: "Resume with access kit" })).toBeVisible();
  await page.getByRole("button", { name: /Validate & create/ }).click();
  await expect(page.getByRole("button", { name: "Download access kit" })).toBeVisible();
  await page.getByLabel("I saved the access kit somewhere secure.").check();
  await page.getByRole("button", { name: /Continue to voters/ }).click();
  await expect(page.getByRole("button", { name: "Generate voter keys" })).toBeVisible();
});

test("renders the Glass Ballot journey and saves review screenshots", async ({ page }) => {
  const status = { value: "open" };
  await page.setViewportSize({ width: 1440, height: 1000 });
  await installMocks(page, status);

  await page.goto("/");
  await expect(page.getByRole("heading", { name: /Count in private/ })).toBeVisible();
  await capture(page, "landing-dark");
  await page.getByRole("button", { name: /Switch to light mode/ }).click();
  await capture(page, "landing-light");

  await page.goto("/organize");
  await expect(page.getByRole("heading", { name: "Shape the election." })).toBeVisible();
  await capture(page, "organize-step-1");
  await page.getByRole("button", { name: /Validate & create/ }).click();
  await expect(page.getByText("ONE-TIME ACCESS KIT")).toBeVisible();
  await capture(page, "tokens");

  await page.goto(`/trustee/${id}`);
  await page.getByLabel("Trustee seat").selectOption("2");
  await page.getByLabel("Trustee token").fill(token);
  await page.getByRole("button", { name: /Open trustee console/ }).click();
  await expect(page.getByText("Your commitment is on the log.")).toBeVisible();
  await capture(page, "trustee-console");
  await page.reload();
  await expect(page.getByRole("heading", { name: /02 \/ Grace/ })).toBeVisible();
  await page.getByRole("button", { name: "Switch trustee" }).click();
  await expect(page.getByLabel("Trustee seat")).toHaveValue("1");
  await expect(page.getByLabel("Trustee token")).toHaveValue("");
  expect(await page.evaluate(() => sessionStorage.getItem("trustee:garden-vote-2026"))).toBeNull();
  expect(
    await page.evaluate(() => sessionStorage.getItem("trustee-seat:garden-vote-2026"))
  ).toBeNull();

  await page.goto(`/e/${id}/vote#c=${secret}`);
  await expect(page.getByRole("group", { name: /Who should lead/ })).toBeVisible();
  await page.getByRole("button", { name: /Avery Chen/ }).click();
  await expect(page.locator(".option-label").first()).toHaveText("Avery Chen");
  await capture(page, "booth-selection");
  await page.getByRole("button", { name: /Review & seal/ }).click();
  await expect(page.getByRole("progressbar", { name: "Ballot proof generation" })).toHaveAttribute(
    "aria-valuenow",
    "2"
  );
  await capture(page, "sealing-animation");
  await expect(page.getByRole("heading", { name: /Sealed\. Your move/ })).toBeVisible();
  const optionA = page.getByRole("button", { name: /Avery Chen/ });
  const optionB = page.getByRole("button", { name: /Jordan Ellis/ });
  await expect(optionA).toBeDisabled();
  await page.getByRole("button", { name: "Change choices" }).click();
  await expect(optionA).toBeEnabled();
  await optionA.click();
  await expect(optionA).toHaveAttribute("aria-pressed", "false");
  await optionB.click();
  await expect(optionB).toHaveAttribute("aria-pressed", "true");
  await page.getByRole("button", { name: /Review & seal/ }).click();
  await expect(page.getByRole("heading", { name: /Sealed\. Your move/ })).toBeVisible();
  await page.getByRole("button", { name: /Cast encrypted ballot/ }).click();
  await expect(page.getByRole("heading", { name: "Your ballot is counted." })).toBeVisible();
  await capture(page, "tracker-reveal");
  const downloadPromise = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download receipt" }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toBe(`receipt-${id}-5.json`);
  const receiptPath = await download.path();
  if (receiptPath === null) throw new Error("The downloaded receipt file is unavailable");
  expect(JSON.parse(await readFile(receiptPath, "utf8"))).toEqual({
    v: 1,
    election: id,
    tracker,
    receipt
  });

  await page.goto(`/e/${id}`);
  await expect(page.getByRole("heading", { name: "Live board" })).toBeVisible();
  await capture(page, "board");

  await page.goto(`/e/${id}/verify`);
  await page.getByLabel("Open receipt file").setInputFiles(receiptPath);
  await expect(page.getByLabel("Ballot tracker")).toHaveValue(tracker);
  await expect(page.getByText("Receipt verified")).toBeVisible();
  await page.getByRole("button", { name: /Verify entire election/ }).click();
  await expect(page.getByText("Election verified")).toBeVisible();
  await capture(page, "verify-success");

  status.value = "complete";
  await page.goto(`/e/${id}/results`);
  await expect(page.getByRole("heading", { name: "A result you can replay." })).toBeVisible();
  await expect(page.locator(".result-label b").first()).toHaveText("1");
  await capture(page, "results");

  await page.evaluate(() => localStorage.removeItem("glass-theme"));
  status.value = "open";
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  await capture(page, "mobile-landing");
  await page.goto(`/e/${id}/vote#c=${secret}`);
  await expect(page.getByRole("group", { name: /Who should lead/ })).toBeVisible();
  await capture(page, "mobile-booth");
});
