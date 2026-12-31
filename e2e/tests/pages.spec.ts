import { expect, test } from "@playwright/test";
import { accessible, fits, openSample, SHOTS, side, signIn } from "./app";

test.beforeEach(async ({ page }) => signIn(page));

test("certificates and settings in both languages and in the dark", async ({ page }) => {
  const name = (part: string) => `${SHOTS}/${test.info().project.name}-${part}.png`;
  await page.getByRole("link", { name: "ใบรับรอง" }).click();
  await page.getByText("รายละเอียดทั้งหมด").first().click();
  await fits(page);
  await accessible(page);
  await page.screenshot({ path: name("certificates") });
  await page.getByRole("button", { name: "เชื่อม YubiKey" }).click();
  await accessible(page);
  await page.screenshot({ path: name("yubikey") });
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);

  await page.getByRole("link", { name: "ตั้งค่า" }).click();
  await fits(page);
  await accessible(page);
  await page.screenshot({ path: name("settings"), fullPage: true });

  await page.emulateMedia({ colorScheme: "dark" });
  await accessible(page);
  await page.getByRole("link", { name: "เซ็นเอกสาร" }).click();
  await openSample(page);
  await side(page, "ตั้งค่าลายเซ็น");
  await accessible(page);
  await page.waitForTimeout(400);
  await page.screenshot({ path: name("dark") });
  await page.setViewportSize({ width: 320, height: 640 });
  await fits(page);
});
