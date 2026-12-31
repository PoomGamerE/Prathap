import { expect, test } from "@playwright/test";
import { accessible, file, FILES, fits, PASSWORD, PHRASE, SHOTS } from "./app";

test("first start, import a .p12, add a timestamp provider", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "ตั้งค่าครั้งแรก" })).toBeVisible();
  await accessible(page);
  await page.getByLabel("รหัสตั้งค่า").fill("wrong");
  await page.getByLabel("รหัสผ่านใหม่", { exact: true }).fill(PASSWORD);
  await page.getByLabel("พิมพ์รหัสผ่านอีกครั้ง", { exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: "สร้างบัญชีและเข้าใช้งาน" }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await page.getByLabel("รหัสตั้งค่า").fill("first-run");
  await page.getByRole("button", { name: "สร้างบัญชีและเข้าใช้งาน" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText("PDF");
  await page.screenshot({ path: `${SHOTS}/setup-start.png` });

  await page.getByRole("link", { name: "ใบรับรอง" }).click();
  await page.getByRole("button", { name: "นำเข้าไฟล์ .p12 / .pfx" }).click();
  await accessible(page);
  const dialog = page.getByRole("dialog");
  await dialog.locator('input[type="file"]').setInputFiles(`${FILES}/signer.p12`);
  await dialog.getByLabel("รหัสของไฟล์", { exact: true }).fill("nope");
  await dialog.getByLabel("ตั้งรหัสปลดล็อกในระบบนี้", { exact: true }).fill(PHRASE);
  await dialog.getByRole("button", { name: "นำเข้า", exact: true }).click();
  await expect(dialog.getByRole("alert")).toBeVisible();
  await dialog.getByLabel("รหัสของไฟล์", { exact: true }).fill("test-pass");
  await dialog.getByRole("button", { name: "นำเข้า", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Somchai Test" })).toBeVisible();

  await page.getByRole("link", { name: "ตั้งค่า" }).click();
  // The public providers are out of reach for a test run.
  await expect(page.getByText("DigiCert", { exact: true })).toBeVisible();
  for (const name of ["DigiCert", "Sectigo", "GlobalSign", "FreeTSA"]) {
    await page.getByRole("button", { name: `ลบ ${name}` }).click();
    await expect(page.getByRole("button", { name: `ลบ ${name}` })).toHaveCount(0);
  }
  await page.getByRole("button", { name: "เพิ่มผู้ให้บริการ" }).click();
  await page.getByLabel("ชื่อ", { exact: true }).fill("Test TSA");
  await page.getByLabel(/RFC 3161/).fill(file("tsa.txt").toString());
  await page.getByRole("dialog").getByRole("button", { name: "เพิ่ม", exact: true }).click();
  await page.getByRole("button", { name: "ทดสอบ" }).click();
  await page.getByRole("button", { name: "เชื่อถือผู้ออกนี้" }).click();
  await expect(page.locator(".notice.good")).toBeVisible();
  await accessible(page);
  await fits(page);
});
