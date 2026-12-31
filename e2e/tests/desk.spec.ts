import { readFileSync, writeFileSync } from "node:fs";
import { expect, type Page, test } from "@playwright/test";
import { accessible, FILES, FIXTURES, fits, openSample, PHRASE, SHOTS, side, signIn } from "./app";

async function shot(page: Page, name: string) {
  await page.screenshot({ path: `${SHOTS}/${test.info().project.name}-${name}.png` });
}

async function draw(page: Page) {
  const pad = page.locator(".pad");
  const box = await pad.boundingBox();
  if (!box) throw new Error("no pad");
  const at = (x: number, y: number) => [box.x + box.width * x, box.y + box.height * y] as const;
  const strokes = [
    [0.12, 0.7, 0.2, 0.2, 0.26, 0.15, 0.24, 0.5, 0.2, 0.78, 0.3, 0.6, 0.36, 0.45, 0.38, 0.7, 0.46, 0.5],
    [0.44, 0.62, 0.52, 0.4, 0.55, 0.7, 0.62, 0.45, 0.66, 0.7, 0.75, 0.5, 0.9, 0.42],
    [0.15, 0.86, 0.4, 0.82, 0.8, 0.78],
  ];
  for (const stroke of strokes) {
    await page.mouse.move(...at(stroke[0] ?? 0, stroke[1] ?? 0));
    await page.mouse.down();
    for (let i = 2; i < stroke.length; i += 2) {
      await page.mouse.move(...at(stroke[i] ?? 0, stroke[i + 1] ?? 0), { steps: 6 });
    }
    await page.mouse.up();
  }
}

async function save(page: Page, name: string): Promise<string> {
  const waiting = page.waitForEvent("download");
  await page.locator(".action-bar").getByRole("link", { name: "ดาวน์โหลด" }).click();
  const path = `${FILES}/out-${test.info().project.name}-${name}.pdf`;
  await (await waiting).saveAs(path);
  return path;
}

test.beforeEach(async ({ page }) => signIn(page));

test("draw a signature, place it and sign with long-term evidence", async ({ page }) => {
  await fits(page);
  await accessible(page);
  await shot(page, "1-start");
  await openSample(page);
  await shot(page, "2-opened");

  await side(page, "ตั้งค่าลายเซ็น");
  await page.getByRole("button", { name: "เลือกหรือสร้างภาพลายเซ็น" }).click();
  await page.locator(".ways").getByRole("radio", { name: "วาด", exact: true }).check();
  await draw(page);
  await accessible(page);
  await shot(page, "3-draw");
  await page.getByRole("button", { name: "ใช้ภาพนี้" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await page.getByRole("textbox", { name: /^เหตุผล/ }).fill("อนุมัติเอกสาร");
  await accessible(page);
  await fits(page);
  await shot(page, "4-options");

  await side(page, "เอกสาร");
  const frame = page.locator(".frame");
  await expect(frame.locator("img")).toBeVisible();
  const before = await frame.boundingBox();
  if (!before) throw new Error("no frame");
  await page.mouse.move(before.x + 40, before.y + 15);
  await page.mouse.down();
  await page.mouse.move(before.x + 10, before.y - 25, { steps: 5 });
  await page.mouse.up();
  const after = await frame.boundingBox();
  expect(Math.abs((after?.x ?? 0) - before.x + 30)).toBeLessThan(2);
  expect(Math.abs((after?.y ?? 0) - before.y + 40)).toBeLessThan(2);
  await frame.focus();
  await page.keyboard.press("ArrowLeft");
  await page.waitForTimeout(600);
  await shot(page, "5-placed");

  await page.getByRole("button", { name: "เซ็นเอกสาร" }).click();
  await expect(page.getByRole("alert")).toHaveText("ใส่รหัสปลดล็อกใบรับรอง");
  await page.getByLabel("รหัสปลดล็อกใบรับรอง", { exact: true }).fill("wrong phrase");
  await page.getByRole("button", { name: "เซ็นเอกสาร" }).click();
  await expect(page.locator(".panel .notice.bad")).toBeVisible();
  await page.getByLabel("รหัสปลดล็อกใบรับรอง", { exact: true }).fill(PHRASE);
  await page.getByRole("button", { name: "เซ็นเอกสาร" }).click();
  await expect(page.getByRole("heading", { name: "เซ็นเรียบร้อย" })).toBeVisible();
  await expect(page.locator(".verdict").first()).toHaveText("ใช้ได้");
  await expect(page.getByText("เก็บถาวร (B-LTA)")).toBeVisible();
  await expect(page.locator(".rows").getByText("อนุมัติเอกสาร")).toBeVisible();
  await accessible(page);
  await shot(page, "6-result");
  await save(page, "drawn-lta");
  await side(page, "เอกสาร");
  await page.waitForTimeout(500);
  await shot(page, "7-signed-page");
});

test("certify with a vector image and a password, then open the locked file", async ({ page }) => {
  await openSample(page);
  await side(page, "ตั้งค่าลายเซ็น");
  await page.locator(".tasks").getByRole("radio", { name: "รับรอง", exact: true }).check();
  await page.getByLabel("รหัสปลดล็อกใบรับรอง", { exact: true }).fill(PHRASE);
  await page.getByRole("button", { name: "เลือกหรือสร้างภาพลายเซ็น" }).click();
  await page.locator(".ways").getByRole("radio", { name: "ไฟล์", exact: true }).check();
  await page.getByRole("dialog").locator('input[type="file"]').setInputFiles(`${FIXTURES}sign.svg`);
  await expect(page.locator(".art-preview img")).toBeVisible();
  await page.getByRole("button", { name: "ใช้ภาพนี้" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await page.getByLabel("กรอกฟอร์มและเซ็นได้").check();
  await page.getByLabel("ล็อกรหัสก่อนรับรอง").check();
  await expect(page.getByLabel(/PDF\/A/).first()).toBeDisabled();
  await page.getByRole("radio", { name: /ทั้งเปิดและแก้ไข/ }).check();
  await page.getByLabel("รหัสเปิดเอกสาร", { exact: true }).fill("open-me");
  await page.getByLabel("รหัสแก้ไข", { exact: true }).fill("owner-secret");
  await page.waitForTimeout(600);
  await shot(page, "8-certify");
  await page.getByRole("button", { name: "รับรองเอกสาร" }).click();
  await expect(page.getByRole("heading", { name: "รับรองเรียบร้อย" })).toBeVisible();
  await expect(page.locator(".verdict").first()).toHaveText("ใช้ได้");
  await shot(page, "9-certified");
  const locked = await save(page, "certified-locked");

  await page.getByRole("button", { name: "เปิดเอกสารใหม่" }).click();
  await page.locator('main input[type="file"]').first().setInputFiles(locked);
  await page.getByLabel("รหัสเปิดเอกสาร", { exact: true }).fill("nope");
  await page.getByRole("button", { name: "เปิดเอกสาร", exact: true }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await page.getByLabel("รหัสเปิดเอกสาร", { exact: true }).fill("open-me");
  await page.getByRole("button", { name: "เปิดเอกสาร", exact: true }).click();
  await expect(page.locator(".page canvas").first()).toBeAttached();
  await side(page, "ตั้งค่าลายเซ็น");
  await page.locator(".tasks").getByRole("radio", { name: "ตรวจ", exact: true }).check();
  await expect(page.locator(".verdict").first()).toHaveText("ใช้ได้");
  await accessible(page);
});

test("a certified file that anyone can read but only the password unlocks for editing", async ({ page }) => {
  await openSample(page);
  await side(page, "ตั้งค่าลายเซ็น");
  await page.locator(".tasks").getByRole("radio", { name: "รับรอง", exact: true }).check();
  await page.getByLabel("รหัสปลดล็อกใบรับรอง", { exact: true }).fill(PHRASE);
  await page.getByLabel("ล็อกรหัสก่อนรับรอง").check();
  await expect(page.getByRole("radio", { name: /จะแก้ไข/ })).toBeChecked();
  await expect(page.getByLabel("รหัสเปิดเอกสาร", { exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "รับรองเอกสาร" }).click();
  await expect(page.getByLabel("รหัสแก้ไข", { exact: true })).toBeFocused();
  await page.getByLabel("รหัสแก้ไข", { exact: true }).fill("edit-me");
  const changes = page.getByLabel("ไม่มีรหัส แก้ได้แค่ไหน");
  await expect(changes).toHaveValue("forms"); // follows what the certification permits
  await changes.selectOption("any");
  await expect(page.getByText("สิทธิ์นี้กว้างกว่าที่ลายเซ็นยอมให้")).toBeVisible();
  await changes.selectOption("none");
  await page.getByLabel("ไม่มีรหัส พิมพ์ได้แค่ไหน").selectOption("low");
  await changes.scrollIntoViewIfNeeded();
  await page.waitForTimeout(400);
  await accessible(page);
  await shot(page, "14-edit-lock");
  await page.getByRole("button", { name: "รับรองเอกสาร" }).click();
  await expect(page.getByRole("heading", { name: "รับรองเรียบร้อย" })).toBeVisible();
  await expect(page.locator(".verdict").first()).toHaveText("ใช้ได้");
  const locked = await save(page, "certified-edit-locked");

  // It opens at once, without any password, and asks for one only when something is to be added.
  await page.getByRole("button", { name: "เปิดเอกสารใหม่" }).click();
  await page.locator('main input[type="file"]').first().setInputFiles(locked);
  await expect(page.locator(".page canvas").first()).toBeAttached();
  await side(page, "ตั้งค่าลายเซ็น");
  await page.getByLabel("รหัสแก้ไข", { exact: true }).fill("nope");
  await page.getByRole("button", { name: "ปลดล็อกการแก้ไข" }).click();
  await expect(page.getByRole("alert")).toHaveText("รหัสแก้ไขไม่ถูกต้อง");
  await accessible(page);
  await shot(page, "15-edit-locked");
  await page.getByLabel("รหัสแก้ไข", { exact: true }).fill("edit-me");
  await page.getByRole("button", { name: "ปลดล็อกการแก้ไข" }).click();
  await expect(page.getByLabel("รหัสแก้ไข", { exact: true })).toHaveCount(0);
});

test("the last signer locks the document", async ({ page }) => {
  await openSample(page);
  await side(page, "ตั้งค่าลายเซ็น");
  await page.getByLabel("รหัสปลดล็อกใบรับรอง", { exact: true }).fill(PHRASE);
  await page.getByLabel("ล็อกเอกสารทันทีหลังเซ็น").check();
  await page.waitForTimeout(400);
  await shot(page, "16-final");
  await page.getByRole("button", { name: "เซ็นเอกสาร" }).click();
  await expect(page.getByRole("heading", { name: "เซ็นเรียบร้อย" })).toBeVisible();
  await expect(page.locator(".verdict").first()).toHaveText("ใช้ได้");
  await expect(page.locator(".rows").getByText("แก้อะไรไม่ได้เลย")).toBeVisible();
  await accessible(page);
  const final = await save(page, "signed-final");

  await page.getByRole("button", { name: "เปิดเอกสารใหม่" }).click();
  await page.locator('main input[type="file"]').first().setInputFiles(final);
  await side(page, "ตั้งค่าลายเซ็น");
  await expect(page.getByText("เอกสารนี้ถูกล็อกไว้ตอนเซ็นหรือรับรอง")).toBeVisible();
  await expect(page.getByRole("button", { name: "เซ็นเอกสาร" })).toHaveCount(0);
});

test("photo of a signature, timestamp only, and a forged file", async ({ page }) => {
  await openSample(page);
  await side(page, "ตั้งค่าลายเซ็น");
  await page.getByRole("button", { name: "เลือกหรือสร้างภาพลายเซ็น" }).click();
  await page.locator(".ways").getByRole("radio", { name: "ไฟล์", exact: true }).check();
  await page.getByRole("dialog").locator('input[type="file"]').setInputFiles(`${FIXTURES}photo.jpg`);
  await expect(page.locator(".art-preview img")).toBeVisible();
  await shot(page, "10-photo");
  await page.getByRole("button", { name: "ใช้ภาพนี้" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);

  await page.locator(".tasks").getByRole("radio", { name: "ประทับเวลา", exact: true }).check();
  await page.locator(".action-bar").getByRole("button", { name: "ประทับเวลา" }).click();
  await expect(page.getByRole("heading", { name: "ประทับเวลาเรียบร้อย" })).toBeVisible();
  await expect(page.locator(".verdict").first()).toHaveText("ใช้ได้");
  await save(page, "timestamp-only");
  await page.getByRole("button", { name: "เปิดเอกสารใหม่" }).click();

  // One digit of the document's own date, inside what the signature covers.
  const bytes = readFileSync(`${FILES}/out-${test.info().project.name}-drawn-lta.pdf`);
  const at = bytes.indexOf("/CreationDate(D:20") + "/CreationDate(D:20".length;
  bytes[at] = bytes[at] === 0x32 ? 0x31 : 0x32;
  const forged = `${FILES}/out-${test.info().project.name}-forged.pdf`;
  writeFileSync(forged, bytes);
  await openSample(page, forged);
  await side(page, "ตั้งค่าลายเซ็น");
  await page.locator(".tasks").getByRole("radio", { name: "ตรวจ", exact: true }).check();
  await expect(page.locator(".verdict").first()).not.toHaveText("ใช้ได้");
  await shot(page, "11-forged");
});
