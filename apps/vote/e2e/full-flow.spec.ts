import { mkdir, readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { expect, test, type Browser, type BrowserContext, type Page } from "@playwright/test";

const passphrase = "Glass-Ballot-E2E-2026!";

interface Voter {
  publicKey: string;
  secret: string;
}

async function saveDownload(page: Page, button: string, fileName: string): Promise<string> {
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: button }).click()
  ]);
  const path = resolve("test-results", fileName);
  await mkdir(resolve("test-results"), { recursive: true });
  await download.saveAs(path);
  return path;
}

async function signInTrustee(
  browser: Browser,
  electionId: string,
  token: string,
  index: number
): Promise<{ context: BrowserContext; page: Page }> {
  const context = await browser.newContext();
  const page = await context.newPage();
  await page.goto(`/trustee/${electionId}`);
  await page.getByLabel("Trustee seat").selectOption(String(index));
  await page.getByLabel("Trustee token").fill(token);
  await page.getByRole("button", { name: /Open trustee console/ }).click();
  await expect(page.getByRole("heading", { name: "The key is shared." })).toBeVisible();
  return { context, page };
}

async function cast(page: Page, option: string, audit = false): Promise<void> {
  await page.getByRole("button", { name: new RegExp(option) }).click();
  await page.getByRole("button", { name: /Review & seal/ }).click();
  await expect(page.getByRole("heading", { name: /Sealed\. Your move/ })).toBeVisible({
    timeout: 30_000
  });
  if (audit) {
    await page.getByRole("button", { name: /Audit \/ Benaloh challenge/ }).click();
    await expect(page.getByText("Benaloh challenge passed")).toBeVisible({ timeout: 30_000 });
    await page.getByRole("button", { name: /Discard challenge & change choices/ }).click();
    await expect(page.getByRole("button", { name: new RegExp(option) })).toHaveAttribute(
      "aria-pressed",
      "true"
    );
    await page.getByRole("button", { name: /Review & seal/ }).click();
    await expect(page.getByRole("heading", { name: /Sealed\. Your move/ })).toBeVisible({
      timeout: 30_000
    });
  }
  await page.getByRole("button", { name: /Cast encrypted ballot/ }).click();
  await expect(page.getByRole("heading", { name: "Your ballot is counted." })).toBeVisible({
    timeout: 30_000
  });
}

test("runs a real election through the app, local API, and Proof Core", async ({
  browser,
  page
}) => {
  test.skip(
    Boolean(process.env.VITE_TURNSTILE_SITEKEY?.trim()),
    "The real-service flow requires a live Turnstile response."
  );
  test.setTimeout(300_000);
  const electionId = `vote-flow-${Date.now()}`;
  const closeAt = new Date(Date.now() + 60 * 60_000);
  const openAt = new Date(Date.now() - 5 * 60_000);
  await page.goto("/organize");
  await page.getByLabel("Election ID").fill(electionId);
  await page.getByLabel("Election title").fill("Glass Ballot End-to-End");
  await page.getByLabel("Organization (optional)").fill("Local Proof Lab");
  await page.getByLabel("Opens").fill(openAt.toISOString().slice(0, 16));
  await page.getByLabel("Closes").fill(closeAt.toISOString().slice(0, 16));
  await page.getByRole("spinbutton", { name: "Voters" }).fill("3");
  await page.getByLabel("Trustees (n)").fill("3");
  await page.getByLabel("Threshold (k)").fill("2");
  await page.getByRole("button", { name: /Validate & create/ }).click();
  await expect(page.getByText("ONE-TIME ACCESS KIT")).toBeVisible({ timeout: 30_000 });

  const kit = await page.locator(".token-panel .copy-field code").allTextContents();
  expect(kit).toHaveLength(5);
  const organizerToken = kit[0];
  const trusteeTokens = kit.slice(1, 4);
  const credentialToken = kit[4];
  if (organizerToken === undefined || credentialToken === undefined || trusteeTokens.length !== 3) {
    throw new Error("Organizer access kit is incomplete");
  }

  await page.getByLabel("I saved the access kit somewhere secure.").check();
  await page.getByRole("button", { name: /Continue to voters/ }).click();
  await page.getByRole("button", { name: /Generate voter keys/ }).click();
  await expect(page.getByRole("button", { name: /Credentials generated/ })).toBeVisible();
  const csvPath = await saveDownload(page, "Download voters.csv", `${electionId}-voters.csv`);
  const csv = await readFile(csvPath, "utf8");
  const voters: Voter[] = csv
    .trim()
    .split(/\r?\n/u)
    .slice(1)
    .map((line) => {
      const row = /^"\d+","([0-9a-f]{64})","([^"]+)"$/u.exec(line);
      const privateLink = row?.[2];
      const secret =
        privateLink === undefined ? null : /#c=([A-Za-z0-9_-]{43})$/u.exec(privateLink)?.[1];
      if (row?.[1] === undefined || secret === undefined || secret === null) {
        throw new Error("Generated voter CSV has an invalid row");
      }
      return { publicKey: row[1], secret };
    });
  expect(voters).toHaveLength(3);

  const trustees: Array<{ context: BrowserContext; page: Page }> = [];
  for (let index = 1; index <= 3; index += 1) {
    const token = trusteeTokens[index - 1];
    if (token === undefined) throw new Error(`Missing trustee token ${index}`);
    const trustee = await signInTrustee(browser, electionId, token, index);
    trustees.push(trustee);
    await trustee.page.getByLabel(/Encrypted backup passphrase/).fill(passphrase);
    await trustee.page.getByRole("button", { name: /Generate key material locally/ }).click();
    await expect(trustee.page.getByText("Trustee key material generated locally.")).toBeVisible({
      timeout: 30_000
    });
    await saveDownload(
      trustee.page,
      "Download encrypted backup",
      `${electionId}-trustee-${index}-initial.json`
    );
    await trustee.page.getByLabel("I saved this backup.").check();
    await trustee.page.getByRole("button", { name: /Publish my commitment/ }).click();
    await expect(trustee.page.getByText("Your commitment is on the log.")).toBeVisible({
      timeout: 30_000
    });
  }

  for (const trustee of trustees) {
    await expect(
      trustee.page.getByRole("button", { name: /Publish encrypted shares/ })
    ).toBeVisible({ timeout: 20_000 });
    await trustee.page.getByRole("button", { name: /Publish encrypted shares/ }).click();
    await expect(trustee.page.getByText("Encrypted trustee shares published.")).toBeVisible({
      timeout: 30_000
    });
  }

  const finalBackups: string[] = [];
  for (let index = 0; index < trustees.length; index += 1) {
    const trustee = trustees[index];
    if (trustee === undefined) throw new Error("Missing trustee page");
    await expect(
      trustee.page.getByRole("button", { name: /Verify shares & download final backup/ })
    ).toBeVisible({ timeout: 20_000 });
    finalBackups.push(
      await saveDownload(
        trustee.page,
        "Verify shares & download final backup",
        `${electionId}-trustee-${index + 1}-final.json`
      )
    );
  }

  await page.getByRole("button", { name: /Upload public keys/ }).click();
  await expect(page.getByText("Every public credential is on the log.")).toBeVisible({
    timeout: 30_000
  });
  await page.getByRole("button", { name: /Prepare to open/ }).click();
  await page.getByRole("button", { name: /Open election/ }).click();
  await expect(page.getByRole("button", { name: /Force close election/ })).toBeVisible({
    timeout: 30_000
  });

  const voterContexts: BrowserContext[] = [];
  const voterPages: Page[] = [];
  for (let index = 0; index < voters.length; index += 1) {
    const voter = voters[index];
    if (voter === undefined) throw new Error("Missing voter credential");
    const context = await browser.newContext();
    const voterPage = await context.newPage();
    voterContexts.push(context);
    voterPages.push(voterPage);
    await voterPage.goto(`/e/${electionId}/vote#c=${voter.secret}`);
    await expect(voterPage.getByRole("group", { name: /Who should lead/ })).toBeVisible({
      timeout: 30_000
    });
    await cast(
      voterPage,
      index === 0 ? "Avery Chen" : index === 1 ? "Jordan Ellis" : "Sam Rivera",
      index === 1
    );
  }

  const firstVoter = voterPages[0];
  if (firstVoter === undefined) throw new Error("Missing first voter page");
  await firstVoter.getByRole("button", { name: /Cast a revote/ }).click();
  await firstVoter.getByRole("button", { name: /Avery Chen/ }).click();
  await firstVoter.getByRole("button", { name: /Jordan Ellis/ }).click();
  await firstVoter.getByRole("button", { name: /Review & seal/ }).click();
  await expect(firstVoter.getByRole("heading", { name: /Sealed\. Your move/ })).toBeVisible({
    timeout: 30_000
  });
  await firstVoter.getByRole("button", { name: /Cast encrypted ballot/ }).click();
  await expect(firstVoter.getByRole("heading", { name: "Your ballot is counted." })).toBeVisible({
    timeout: 30_000
  });

  await page.getByRole("button", { name: /Force close election/ }).click();
  await expect(
    page.getByText("Election closed. Results are being prepared by trustees.")
  ).toBeVisible({
    timeout: 30_000
  });

  for (let index = 0; index < 2; index += 1) {
    const token = trusteeTokens[index];
    const backup = finalBackups[index];
    if (token === undefined || backup === undefined)
      throw new Error("Missing final trustee backup");
    const trustee = await signInTrustee(browser, electionId, token, index + 1);
    await trustee.page.getByLabel(/Encrypted backup passphrase/).fill(passphrase);
    await trustee.page.getByLabel("Restore final encrypted backup").setInputFiles(backup);
    await trustee.page.getByRole("button", { name: /Restore final backup/ }).click();
    await expect(
      trustee.page.getByText("Encrypted trustee backup restored in the worker.")
    ).toBeVisible({
      timeout: 30_000
    });
    await trustee.page.getByRole("button", { name: /Publish partial decryption/ }).click();
    await expect(trustee.page.getByText("Partial decryption published.")).toBeVisible({
      timeout: 30_000
    });
    await trustee.context.close();
  }

  await page.goto(`/e/${electionId}`);
  await expect(page.getByRole("heading", { name: "Live board" })).toBeVisible({
    timeout: 30_000
  });
  await expect(page.getByText("Threshold reached · result published")).toBeVisible({
    timeout: 30_000
  });
  await page.goto(`/e/${electionId}/verify`);
  await page.getByRole("button", { name: /Verify entire election/ }).click();
  await expect(page.getByText("Election verified")).toBeVisible({ timeout: 60_000 });
  await page.goto(`/e/${electionId}/results`);
  await expect(page.getByRole("heading", { name: "A result you can replay." })).toBeVisible({
    timeout: 30_000
  });
  await expect(page.locator(".result-label b")).toHaveText(["0", "2", "1"], {
    timeout: 30_000
  });

  for (const trustee of trustees) await trustee.context.close();
  for (const context of voterContexts) await context.close();
});
