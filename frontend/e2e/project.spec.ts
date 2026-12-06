import { expect, test } from "@playwright/test";
import { execFileSync } from "node:child_process";

const apiKey = process.env.P33_API_KEY || process.env.P33_E2E_KEY || "";

async function connect(page: import("@playwright/test").Page) {
  await page.goto("/");
  await page.getByLabel("API key").fill(apiKey);
  await page.getByRole("button", { name: "Connect" }).click();
  await expect(page.getByRole("button", { name: "Allowed: read own document" })).toBeVisible();
}

test.beforeAll(() => {
  if (!apiKey) throw new Error("P33_API_KEY is required for policy-admin browser scenarios");
});

test.afterAll(() => {
  execFileSync(process.execPath, ["scripts/screenshots.mjs"], { stdio: "pipe", env: process.env });
});

test("an allowed read shows the ALLOW verdict and the matched grant", async ({ page }) => {
  await connect(page);
  await page.getByRole("button", { name: "Allowed: read own document" }).click();
  await expect(page.getByRole("status").filter({ hasText: "ALLOW" })).toBeVisible();
  await expect(page.getByText("role.policy_admin.document.read").first()).toBeVisible();
});

test("a cross-tenant read is denied by tenant isolation before any grant", async ({ page }) => {
  await connect(page);
  await page.getByRole("button", { name: "Denied: cross-tenant read" }).click();
  await expect(page.getByRole("status").filter({ hasText: "DENY" })).toBeVisible();
  await expect(page.getByText("tenant.cross_tenant").first()).toBeVisible();
});

test("an OPA timeout is reported as fail closed, not as an allow", async ({ page }) => {
  await connect(page);
  await page.getByRole("button", { name: "Fault: OPA timeout, fail closed" }).click();
  await expect(page.getByText("DEPENDENCY_TIMEOUT").first()).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: "ALLOW" })).toHaveCount(0);
});

test("the decision log never shows purpose text", async ({ page }) => {
  await connect(page);
  await page.getByRole("button", { name: "Allowed: read own document" }).click();
  await page.getByRole("button", { name: "Decision Log" }).click();
  await expect(page.getByRole("heading", { name: "Decision Log" })).toBeVisible();
  await expect(page.getByText("chars").first()).toBeVisible();
  await expect(page.getByText("Policy console demo")).toHaveCount(0);
});
