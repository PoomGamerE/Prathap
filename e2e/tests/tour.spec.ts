import { devices, expect, type Page, test } from "@playwright/test";
import { FIXTURES, openSample, PHRASE, SHOTS, side, signIn } from "./app";

// Pictures for the README and docs: npx playwright test --project=tour
const SIZES = {
  desk: { viewport: { width: 1440, height: 1000 }, deviceScaleFactor: 1.5 },
  tablet: { ...devices["iPad (gen 7)"], defaultBrowserType: undefined },
  phone: { ...devices["iPhone 13"], defaultBrowserType: undefined },
};

async function vector(page: Page) {
  await page.getByRole("button", { name: "เลือกหรือสร้างภาพลายเซ็น" }).click();
  await page.locator(".ways").getByRole("radio", { name: "ไฟล์", exact: true }).check();
  await page.getByRole("dialog").locator('input[type="file"]').setInputFiles(`${FIXTURES}sign.svg`);
  await page.getByRole("button", { name: "ใช้ภาพนี้" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
}

for (const [name, size] of Object.entries(SIZES)) {
  test(name, async ({ browser }) => {
    const page = await browser.newPage({ ...size, locale: "th-TH", timezoneId: "Asia/Bangkok" });
    await signIn(page);
    await openSample(page);
    await side(page, "ตั้งค่าลายเซ็น");
    await vector(page);
    await page.locator(".tasks").getByRole("radio", { name: "รับรอง", exact: true }).check();
    await page.getByLabel("รหัสปลดล็อกใบรับรอง", { exact: true }).fill(PHRASE);
    await page.locator(".panel").evaluate((panel) => panel.scrollTo(0, 0));
    await page.waitForTimeout(800);
    await page.screenshot({ path: `${SHOTS}/tour-${name}-options.png` });
    await side(page, "เอกสาร");
    await page.waitForTimeout(500);
    await page.screenshot({ path: `${SHOTS}/tour-${name}.png` });
    await page.getByRole("button", { name: "รับรองเอกสาร" }).click();
    await expect(page.getByRole("heading", { name: "รับรองเรียบร้อย" })).toBeVisible();
    await page.waitForTimeout(800);
    await page.screenshot({ path: `${SHOTS}/tour-${name}-result.png` });
  });
}
