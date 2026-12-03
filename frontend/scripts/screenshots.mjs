// Capture screenshots of the running console into docs/screenshots/.
// Usage (from frontend/, with the API and UI running):  node scripts/screenshots.mjs
// Set P33_PROJECT_ROOT to run from a copy of frontend/ elsewhere (for example, a colon-free mirror).
// The policy-admin key is read from ../.env locally and is never printed.
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "@playwright/test";

const here = dirname(fileURLToPath(import.meta.url));
const projectRoot = process.env.P33_PROJECT_ROOT || resolve(here, "..", "..");
const outDir = resolve(projectRoot, "docs", "screenshots");
const baseURL = process.env.P33_BASE_URL || "http://127.0.0.1:5233";

const env = Object.fromEntries(
  readFileSync(resolve(projectRoot, ".env"), "utf8")
    .split("\n")
    .filter((line) => line.includes("="))
    .map((line) => {
      const index = line.indexOf("=");
      return [line.slice(0, index).trim(), line.slice(index + 1).trim()];
    }),
);
const apiKey = env.P33_API_KEY;
if (!apiKey) throw new Error("P33_API_KEY missing from .env");

const browser = await chromium.launch();
const context = await browser.newContext({ viewport: { width: 1440, height: 1100 }, reducedMotion: "reduce" });
const page = await context.newPage();
const consoleErrors = [];
page.on("console", (message) => {
  if (message.type() === "error") consoleErrors.push(message.text());
});

let captured = 0;
async function shot(name, fullPage = true) {
  await page.waitForTimeout(400);
  await page.screenshot({ path: resolve(outDir, name), fullPage });
  captured += 1;
  console.log(`captured ${name}`);
}

await page.goto(baseURL);
await page.getByLabel("API key").fill(apiKey);
await page.getByRole("button", { name: "Connect" }).click();
await page.getByText("Connected as policy_admin").waitFor();

await page.getByRole("button", { name: "Allowed: publish with MFA" }).click();
await page.getByRole("status").filter({ hasText: "ALLOW" }).waitFor();
await shot("decision-allow.png");

await page.getByRole("button", { name: "Denied: cross-tenant read" }).click();
await page.getByRole("status").filter({ hasText: "DENY" }).waitFor();
await shot("decision-cross-tenant-deny.png");

await page.getByRole("button", { name: "Fault: OPA timeout, fail closed" }).click();
await page.getByText("DEPENDENCY_TIMEOUT").first().waitFor();
await shot("decision-fail-closed.png");

await page.getByRole("button", { name: "Fault: log ack lost, unknown outcome" }).click();
await page.getByText("Outcome unknown").waitFor();
await shot("decision-unknown-outcome.png");

await page.getByRole("button", { name: "Decision Log" }).click();
await page.getByRole("heading", { name: "Decision Log" }).waitFor();
await shot("decision-log.png");

await page.getByRole("button", { name: "About this Project" }).click();
await page.getByRole("heading", { name: "About this Project" }).waitFor();
await shot("knowledge-about.png");

await page.getByRole("button", { name: "Code Explained" }).click();
await page.getByText("Read the code that is actually running").waitFor();
await shot("knowledge-code-explained.png");

await page.getByRole("button", { name: "Term Glossary" }).click();
await page.getByRole("heading", { name: "Term Glossary" }).waitFor();
await shot("knowledge-glossary.png");

await page.getByRole("button", { name: "API Explorer" }).click();
await page.getByRole("heading", { name: "API Explorer" }).waitFor();
await shot("api-explorer.png");

await page.getByRole("button", { name: "Check My Understanding" }).click();
await page.getByRole("heading", { name: "Check My Understanding" }).waitFor();
await shot("check-my-understanding.png");

await page.setViewportSize({ width: 390, height: 844 });
await page.getByRole("button", { name: "Decision Console" }).click();
await page.getByRole("heading", { name: "Ask the policy engine" }).waitFor();
await page.getByRole("button", { name: "Allowed: publish with MFA" }).click();
await page.getByRole("status").filter({ hasText: "ALLOW" }).waitFor();
await shot("mobile-decision.png");

await browser.close();
console.log(`captured ${captured} screenshots; console errors: ${consoleErrors.length}`);
