import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { expect, test, type Page, type Route } from "@playwright/test";
import type { BallotManifest } from "../src/model";

const id = "garden-vote-2026";
const secret = "A".repeat(43);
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
  origin: "https://log.example",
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

async function capture(page: Page, name: string): Promise<void> {
  const directory = resolve("e2e/screenshots");
  await mkdir(directory, { recursive: true });
  await page.screenshot({
    path: resolve(directory, `${name}.png`),
    fullPage: true,
    animations: "disabled"
  });
}

async function installMocks(page: Page, status: { value: string }): Promise<void> {
  await page.addInitScript(() => {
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
            case "credential.publicKey":
              return "b".repeat(64);
            case "credentials.generate":
              return Array.from({ length: Number(message.payload.count) }, (_, index) => ({
                publicKey: (index + 1).toString(16).padStart(64, "0"),
                secret: "A".repeat(43)
              }));
            case "trustee.create":
              return { handle: "trustee-handle", commit: { index: message.payload.index } };
            case "trustee.backup":
              return { v: 1, salt: "aa", nonce: "bb", ciphertext: "cc" };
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
                origin: "https://log.example",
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
          message.method === "ballot.create" ? 650 : 15
        );
      }
    }
    Object.defineProperty(window, "Worker", { configurable: true, value: LocalWorker });
  });

  await page.route("**/v1/elections**", async (route: Route) => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    const headers = {
      "access-control-allow-origin": "http://127.0.0.1:4173",
      "access-control-allow-headers": "authorization,content-type",
      "access-control-allow-methods": "GET,POST,OPTIONS"
    };
    if (request.method() === "OPTIONS") return route.fulfill({ status: 204, headers });
    const summary = {
      manifest,
      status: status.value,
      counts: {
        trusteeCommits: 3,
        trusteeShares: 3,
        credentialChunks: 1,
        credentials: 3,
        casts: 1,
        partialDecryptions: 2
      },
      checkpoint: "signed-checkpoint",
      origin: "https://log.example",
      verifierKey: "a".repeat(64),
      logPending: false
    };
    if (path === "/v1/elections")
      return route.fulfill({
        status: 201,
        headers,
        json: {
          organizerToken: token,
          trusteeTokens: [token, token, token],
          credentialToken: token
        }
      });
    if (path.endsWith("/board")) {
      const from = Number(url.searchParams.get("from") ?? 0);
      const limit = Number(url.searchParams.get("limit") ?? 200);
      return route.fulfill({
        status: 200,
        headers,
        json: board.filter((entry) => entry.index >= from).slice(0, limit)
      });
    }
    if (path.endsWith("/export"))
      return route.fulfill({
        status: 200,
        headers,
        json: { v: 1, origin: "https://log.example", checkpoint: "signed-checkpoint", entries: [] }
      });
    if (path.endsWith("/aggregates")) return route.fulfill({ status: 200, headers, json: [] });
    if (path.endsWith("/last"))
      return route.fulfill({ status: 200, headers, json: { lastTracker: "" } });
    if (path.includes("/ballots/"))
      return route.fulfill({ status: 200, headers, json: { index: 5, receipt } });
    if (request.method() === "POST" && path.endsWith("/cast"))
      return route.fulfill({
        status: 200,
        headers,
        json: { index: 5, receipt, tracker: "ABCD EFGH", checkpoint: "signed-checkpoint" }
      });
    if (path.endsWith("/summary")) return route.fulfill({ status: 200, headers, json: summary });
    if (path === `/v1/elections/${id}`)
      return route.fulfill({ status: 200, headers, json: summary });
    if (request.method() === "POST")
      return route.fulfill({ status: 200, headers, json: { index: 7, receipt } });
    return route.fulfill({ status: 404, headers, json: { error: "not_found" } });
  });
}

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
  await page.getByLabel("Trustee token").fill(token);
  await page.getByRole("button", { name: /Open trustee console/ }).click();
  await expect(page.getByText("Your commitment is on the log.")).toBeVisible();
  await capture(page, "trustee-console");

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
  await page.getByRole("button", { name: /Cast encrypted ballot/ }).click();
  await expect(page.getByRole("heading", { name: "Your ballot is counted." })).toBeVisible();
  await capture(page, "tracker-reveal");

  await page.goto(`/e/${id}`);
  await expect(page.getByRole("heading", { name: "Live board" })).toBeVisible();
  await capture(page, "board");

  await page.goto(`/e/${id}/verify?tracker=${encodeURIComponent("ABCD EFGH")}`);
  await page.getByRole("button", { name: /Verify tracker/ }).click();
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
