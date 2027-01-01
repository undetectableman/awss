import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

import { expect, test } from "@playwright/test";

import { TARGETS } from "../playwright.config";

const USERNAME = "e2e-admin";
const PASSWORD = "e2e-password-1";
const NEW_PASSWORD = "e2e-password-2";

test("setup → login → scan → report → password → logout", async ({ page }) => {
  test.setTimeout(600_000);
  // The Content-Security-Policy is enforced (spec 022): any page of the flow that breaks it fails
  // the test. Only violations and uncaught errors count; a plain network line (the 401 after the
  // logout) is not one, and Lighthouse's console-error assertion covers the pages it audits.
  const problems: string[] = [];
  page.on("console", (message) => {
    if (/content security policy/i.test(message.text())) problems.push(message.text());
  });
  page.on("pageerror", (error) => problems.push(`uncaught: ${error.message}`));

  // First run: the app sends us to /setup.
  await page.goto("/");
  await expect(page).toHaveURL(/\/setup$/);
  await page.getByLabel("Username").fill(USERNAME);
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await page.getByLabel("Confirm password").fill(PASSWORD);
  await page.getByRole("button", { name: "Create account" }).click();

  // Then to /login with a success notice.
  await expect(page).toHaveURL(/\/login/);
  await page.getByLabel("Username").fill(USERNAME);
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();

  await expect(page).toHaveURL(/\/scans$/);

  // New passive scan of the local fixture app.
  await page.getByRole("link", { name: "New scan" }).first().click();
  await expect(page).toHaveURL(/\/scans\/new$/);
  await page.getByLabel("Target").fill(TARGETS.fixture);
  await page.getByRole("button", { name: "Start scan" }).click();

  // Land on the detail view and wait for it to finish.
  await expect(page).toHaveURL(/\/scans\/\d+$/);
  await expect(page.getByText("Completed", { exact: true })).toBeVisible({ timeout: 60_000 });

  // Findings are listed.
  await expect(page.getByRole("heading", { name: "Findings" })).toBeVisible();
  await expect(page.getByRole("table").first()).toBeVisible();
  const scanEvidence: Array<{
    profile: string;
    scanId: string;
    status: "completed";
    visibleFindingRows: number;
    findingCount: number;
  }> = [
    {
      profile: "Passive Only",
      scanId: new URL(page.url()).pathname.split("/").pop() as string,
      status: "completed",
      visibleFindingRows: await page.getByRole("table").first().locator("tbody tr").count(),
      findingCount: 0,
    },
  ];
  const passiveReportResponse = await page.request.get(
    `/api/scans/${scanEvidence[0].scanId}/report?format=json&download=false`,
  );
  expect(passiveReportResponse.ok()).toBe(true);
  scanEvidence[0].findingCount = (await passiveReportResponse.json()).findings.length;

  // The dependency fingerprint pass detected the vulnerable jQuery the fixture ships (spec 004).
  await expect(page.getByRole("heading", { name: "Detected technologies" })).toBeVisible();
  await expect(page.getByRole("button", { name: /^Vulnerable · \d+ advisor/ })).toBeVisible();

  // Exercise both real active profiles through the browser against the local, intentionally
  // vulnerable fixture. Keep the request envelope small and the delay at zero; no external host
  // is contacted. Stored XSS remains explicitly OFF, including on Advanced Authorized.
  const runActiveProfile = async (profileName: "Safe Active" | "Advanced Authorized") => {
    await page.goto("/scans/new");
    await page.getByLabel("Target").fill(TARGETS.fixture);
    await page.getByRole("combobox", { name: "Mode" }).click();
    await page.getByRole("option", { name: "Active (intrusive)" }).click();
    await page.getByRole("button", { name: profileName, exact: true }).click();
    await page.getByLabel("Authorized by (required)").fill("AWSS local browser acceptance test");
    await page.getByLabel("Max pages").fill("1");
    await page.getByLabel("Delay between requests (ms)").fill("0");
    if (profileName === "Advanced Authorized") {
      const storedXss = page.getByRole("checkbox", { name: /stored xss opt-in/i });
      await expect(storedXss).toBeVisible();
      await expect(storedXss).not.toBeChecked();
    }
    await page.getByRole("button", { name: "Start scan" }).click();
    await expect(page).toHaveURL(/\/scans\/\d+$/);
    await expect(page.getByText("Completed", { exact: true })).toBeVisible({ timeout: 240_000 });
    await expect(page.getByRole("heading", { name: "Findings" })).toBeVisible();
    await expect(page.getByRole("table").first()).toBeVisible();
    const reportResponse = await page.request.get(
      `/api/scans/${new URL(page.url()).pathname.split("/").pop()}/report?format=json&download=false`,
    );
    expect(reportResponse.ok()).toBe(true);
    const reportData = await reportResponse.json();
    return {
      scanId: new URL(page.url()).pathname.split("/").pop() as string,
      visibleFindingRows: await page.getByRole("table").first().locator("tbody tr").count(),
      findingCount: reportData.findings.length as number,
    };
  };

  const safeActive = await runActiveProfile("Safe Active");
  const safeActiveScanId = safeActive.scanId;
  scanEvidence.push({ profile: "Safe Active", ...safeActive, status: "completed" });
  expect(Number(safeActiveScanId)).toBeGreaterThan(0);
  const advanced = await runActiveProfile("Advanced Authorized");
  const advancedScanId = advanced.scanId;
  scanEvidence.push({
    profile: "Advanced Authorized (Stored XSS OFF)",
    ...advanced,
    status: "completed",
  });
  expect(Number(advancedScanId)).toBeGreaterThan(0);

  const evidenceDirectory = resolve(__dirname, "../../artifacts");
  mkdirSync(evidenceDirectory, { recursive: true });
  writeFileSync(
    resolve(evidenceDirectory, "ui-browser-scan-acceptance-20270101.json"),
    `${JSON.stringify(
      {
        browser: "Chromium (local system Chrome)",
        target: new URL(TARGETS.fixture).origin,
        scope: "loopback-only fixture; no external target traffic",
        mobileViewport:
          "390x844; no horizontal overflow on scans, new scan, checks, scan detail or settings",
        scans: scanEvidence,
      },
      null,
      2,
    )}\n`,
    "utf8",
  );

  // Advanced is a distinct selectable profile, but its stored-XSS opt-in was not submitted.
  // Both real scan details remain accessible from the scan list.
  await page.goto("/scans");
  await expect(page.getByRole("heading", { name: /scans/i })).toBeVisible();
  await expect(page.locator(`a[href="/scans/${safeActiveScanId}"]`)).toBeVisible();
  await expect(page.locator(`a[href="/scans/${advancedScanId}"]`)).toBeVisible();

  // Check catalogue and its live filters through the primary navigation.
  await page.getByRole("link", { name: "Checks", exact: true }).click();
  await expect(page).toHaveURL(/\/checks$/);
  await expect(page.getByRole("heading", { name: "Check catalogue" })).toBeVisible();
  await expect(page.getByText(/\d+ checks\. These are the same checks/i)).toBeVisible();
  await page.getByRole("combobox", { name: "Filter by mode" }).click();
  await page.getByRole("option", { name: "Passive Only" }).click();
  await expect(page.getByText(/\d+ checks\. These are the same checks/i)).toBeVisible();
  await page.getByRole("combobox", { name: "Filter by mode" }).click();
  await page.getByRole("option", { name: "All modes" }).click();

  // Responsive navigation: the desktop links collapse into the menu on a phone-sized viewport.
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.getByRole("button", { name: "Open menu" })).toBeVisible();
  const assertNoHorizontalOverflow = async (route: string) => {
    const mobileOverflow = await page.evaluate(() => {
      const width = window.innerWidth;
      return Array.from(document.body.querySelectorAll("*"))
        .map((element) => {
          const rect = element.getBoundingClientRect();
          return {
            tag: element.tagName.toLowerCase(),
            text: element.textContent?.trim().slice(0, 60),
            className: typeof element.className === "string" ? element.className : "",
            left: Math.round(rect.left),
            right: Math.round(rect.right),
            width: Math.round(rect.width),
          };
        })
        .filter((element) => element.right > width + 1 || element.left < -1)
        .slice(0, 12);
    });
    expect(
      await page.locator("html").evaluate((element) => element.scrollWidth),
      `${route} mobile overflow: ${JSON.stringify(mobileOverflow)}`,
    ).toBeLessThanOrEqual(390);
  };
  await assertNoHorizontalOverflow("Check catalogue");
  await page.getByRole("button", { name: "Open menu" }).click();
  await page.getByRole("menuitem", { name: "Settings" }).click();
  await expect(page).toHaveURL(/\/settings$/);
  await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "About" })).toBeVisible();
  await assertNoHorizontalOverflow("Settings");
  await page.goto("/scans");
  await assertNoHorizontalOverflow("Scan list");
  await page.goto("/scans/new");
  await assertNoHorizontalOverflow("New scan form");
  await page.goto(`/scans/${advancedScanId}`);
  await assertNoHorizontalOverflow("Scan detail");
  await page.setViewportSize({ width: 1280, height: 900 });

  await page.goto(`/scans/${advancedScanId}`);

  // Download the JSON report and confirm it parses.
  await page.getByRole("button", { name: "Report", exact: true }).click();
  for (const format of ["JSON", "SARIF", "HTML", "Markdown"]) {
    await expect(page.getByRole("menuitem", { name: format, exact: true })).toBeVisible();
  }
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("menuitem", { name: "JSON" }).click(),
  ]);
  expect(download.suggestedFilename()).toMatch(/^awss-\d+\.json$/);
  const path = await download.path();
  const parsed = JSON.parse(readFileSync(path, "utf-8"));
  expect(parsed).toHaveProperty("findings");

  // The inline preview (spec 022 RF-05): a sandboxed `blob:` frame that inherits the page's policy,
  // so it renders only because of `frame-src blob:` and the policy's inline styles.
  await page.getByRole("button", { name: "Preview report" }).click();
  await expect(page.locator('iframe[title="HTML report preview"]')).toHaveAttribute("sandbox", "");
  const preview = page.frameLocator('iframe[title="HTML report preview"]');
  await expect(preview.getByRole("heading", { level: 1 })).toBeVisible();
  // The report sets `body { font: 15px ... }`; an unstyled frame would show the browser's 16px.
  expect(await preview.locator("body").evaluate((el) => getComputedStyle(el).fontSize)).toBe(
    "15px",
  );
  await page.keyboard.press("Escape");
  await expect(page.locator('iframe[title="HTML report preview"]')).toHaveCount(0);

  // The HTML report opened inline in its own tab (issue #163): it arrives with the sandbox policy
  // and nosniff, and still renders, because its inline <style> is the one thing the policy allows.
  const scanId = new URL(page.url()).pathname.split("/").pop();
  const reportTab = await page.context().newPage();
  const violations: string[] = [];
  reportTab.on("console", (message) => {
    if (/content security policy/i.test(message.text())) violations.push(message.text());
  });
  const reportResponse = await reportTab.goto(
    `/api/scans/${scanId}/report?format=html&download=false`,
  );
  expect(reportResponse?.headers()["x-content-type-options"]).toBe("nosniff");
  expect(reportResponse?.headers()["content-security-policy"]).toBe(
    "sandbox; default-src 'none'; style-src 'unsafe-inline'",
  );
  await expect(reportTab.getByRole("heading", { level: 1 })).toBeVisible();
  // The report sets `body { font: 15px ... }`; the browser default would be 16px.
  expect(await reportTab.evaluate(() => getComputedStyle(document.body).fontSize)).toBe("15px");
  expect(violations).toEqual([]);
  await reportTab.close();

  // Change the password.
  await page.goto("/settings");
  await page.getByLabel("Current password").fill(PASSWORD);
  await page.getByLabel("New password", { exact: true }).fill(NEW_PASSWORD);
  await page.getByLabel("Confirm new password").fill(NEW_PASSWORD);
  await page.getByRole("button", { name: "Change password" }).click();
  await expect(page.getByText("Password changed.")).toBeVisible();

  // Log out.
  await page
    .getByRole("button", { name: /log out/i })
    .first()
    .click();
  await expect(page).toHaveURL(/\/login$/);
  // The dashboard goes to /login whether or not the API ended the session: only a page that
  // needs one tells them apart.
  await page.goto("/scans");
  await expect(page).toHaveURL(/\/login\?next=%2Fscans$/);

  expect(problems).toEqual([]);
});
