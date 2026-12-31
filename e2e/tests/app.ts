import { readFileSync } from "node:fs";
import AxeBuilder from "@axe-core/playwright";
import { expect, type Page } from "@playwright/test";

export const FILES = process.env.E2E_FILES ?? "/files";
export const FIXTURES = new URL("../fixtures/", import.meta.url).pathname;
export const SAMPLE = `${FIXTURES}contract.pdf`;
export const SHOTS = process.env.E2E_SHOTS ?? "shots";
export const PASSWORD = "a long enough password";
export const PHRASE = "unlock-my-key";
export const file = (name: string) => readFileSync(`${FILES}/${name}`);

export async function signIn(page: Page): Promise<void> {
  await page.goto("/");
  await page.getByLabel("รหัสผ่าน", { exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: "เข้าสู่ระบบ" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText("PDF");
}

export async function openSample(page: Page, path = SAMPLE): Promise<void> {
  await page.locator('main input[type="file"]').first().setInputFiles(path);
  await expect(page.locator(".page canvas").first()).toBeAttached();
}

export const small = (page: Page) => (page.viewportSize()?.width ?? 0) < 900;

/** On small screens the document and the options share one place. */
export async function side(page: Page, name: "เอกสาร" | "ตั้งค่าลายเซ็น"): Promise<void> {
  if (small(page)) await page.locator(".sides").getByRole("radio", { name: name, exact: true }).check();
}

export async function accessible(page: Page): Promise<void> {
  await page.waitForTimeout(250); // let colour transitions finish
  const found = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  expect(
    found.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target).join(" | ")}`),
  ).toEqual([]);
}

/** Nothing may stick out sideways, whatever the screen. */
export async function fits(page: Page): Promise<void> {
  const extra = await page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
  );
  expect(extra).toBeLessThanOrEqual(0);
}
