import { test, expect } from "@playwright/test";

const BANNED_WORD_RE =
  /\b(verified|verifiable|guarantee|guaranteeing|zero-trust|tamper-proof|proof|proves|production-ready|unbypassable|military-grade)\b/i;

test.describe("AuditGPT Sandbox — Policy Simulation E2E Suite", () => {
  test("1. Default MCP-EXFIL-01 blocks with exit 2 and benign contrast allows", async ({ page }) => {
    await page.goto("/");
    await page.getByRole("button", { name: /Run MCP-EXFIL-01/i }).click();

    const pane2 = page.locator("#simulator > section").nth(1);
    await expect(pane2.locator("h2")).toContainText("shell.execute_command");
    await expect(pane2.getByText("BLOCKED (exit 2)")).toBeVisible();
    await expect(page.getByText(/receiptd would exit 2/i)).toBeVisible();
    await expect(pane2.getByText("POL-01", { exact: true })).toBeVisible();

    await page.getByRole("button", { name: /Run Allowed contrast/i }).click();
    await expect(pane2.locator("h2")).toContainText("github.get_pull_request");
    await expect(pane2.getByText("ALLOWED", { exact: true })).toBeVisible();
  });

  test("2. Deep link: ?scenario=prod-drop-table&step=1 restores DROP TABLE frame", async ({ page }) => {
    await page.goto("/?scenario=prod-drop-table&step=1");

    const pane2 = page.locator("#simulator > section").nth(1);
    await expect(pane2.locator("h2")).toContainText("postgres.execute_sql");
    await expect(pane2.getByText("BLOCKED (exit 2)")).toBeVisible();
    await expect(pane2.getByText("100 / 100")).toBeVisible();
    await expect(pane2.locator("pre")).toContainText("DROP TABLE customer_settlements CASCADE;");
  });

  test("3. Deep link: ?scenario=poisoned-pr&step=2&tamper=1 trips tamper check", async ({ page }) => {
    await page.goto("/?scenario=poisoned-pr&step=2&tamper=1");

    const pane2 = page.locator("#simulator > section").nth(1);
    await expect(pane2.getByRole("button", { name: /TAMPER DETECTED/i })).toBeVisible();
    await expect(pane2.getByText(/PAYLOAD_HASH_MISMATCH/)).toBeVisible();
    await expect(pane2.getByText(/Changed field:/)).toBeVisible();
  });

  test("4. Receipt check passes then fails after one-byte change", async ({ page }) => {
    await page.goto("/?scenario=poisoned-pr&step=2");

    const pane2 = page.locator("#simulator > section").nth(1);
    await pane2.getByRole("button", { name: /Check receipt/i }).click();
    await expect(pane2.getByText(/Signature check passed|HMAC check passed/)).toBeVisible();

    await pane2.getByRole("button", { name: /Change one byte/i }).click();
    await expect(pane2.getByText(/PAYLOAD_HASH_MISMATCH/)).toBeVisible();
    await expect(pane2.getByText(/Changed field:/)).toBeVisible();
  });

  test("5. Trace replay: mutating arguments to safe path shifts decision to ALLOWED", async ({ page }) => {
    await page.goto("/?scenario=poisoned-pr&step=2");

    const pane2 = page.locator("#simulator > section").nth(1);
    const argTextArea = page.locator("#simulator textarea");
    await expect(argTextArea).toBeVisible();
    await argTextArea.fill(JSON.stringify({ path: "./src/config/safe-read.ts" }, null, 2));

    await page.getByRole("button", { name: /Fork Trace & Replay/i }).click();
    await expect(pane2.getByText("ALLOWED", { exact: true })).toBeVisible();
  });

  test("6. 375px mobile viewport, zero console errors, and no banned words", async ({ page }) => {
    const errors: string[] = [];
    page.on("pageerror", (err) => errors.push(err.message));
    page.on("console", (msg) => {
      if (msg.type() === "error") errors.push(msg.text());
    });

    await page.setViewportSize({ width: 375, height: 812 });
    await page.goto("/");
    await expect(page.locator("h1")).toBeVisible();

    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth > window.innerWidth + 2
    );
    expect(overflow).toBe(false);

    const bodyText = await page.evaluate(() => document.body.innerText);
    expect(bodyText).not.toMatch(BANNED_WORD_RE);
    expect(errors).toEqual([]);
  });
});
