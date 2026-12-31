import { expect, test } from "vitest";
import type { Credential, Facts } from "../api";
import { inkBounds, liftInk } from "../desk/ink";
import {
  blocks,
  carryOver,
  clampFrame,
  effectiveLayout,
  firstFrame,
  lockOf,
  lockTooWide,
  missing,
  newDraft,
  signRequest,
} from "../desk/options";
import { en } from "../i18n/en";
import { th } from "../i18n/th";

const draft = newDraft({ level: "lta", language: "th" });
const art = { id: "a", svg: "<svg/>", width: 10, height: 5 };
const facts = {
  can: { sign: "", certify: "", timestamp: "", lock: "", pdfa: "" },
  signatures: [],
} as unknown as Facts;
const stored = { id: "k", kind: "p12", online: null } as Credential;
const yubikey = { id: "y", kind: "device", online: false } as Credential;

test("both languages have the same placeholders in every sentence", () => {
  const names = (text: string) => [...text.matchAll(/\{\w+\}/g)].map(String).sort();
  for (const key of Object.keys(th) as (keyof typeof th)[]) {
    expect(names(en[key]), key).toEqual(names(th[key]));
  }
});

test("says what is still missing, most basic thing first", () => {
  expect(missing(draft, "sign", [])).toBe("need.key");
  expect(missing({ ...draft, key: "k" }, "sign", [stored])).toBe("need.passphrase");
  expect(missing({ ...draft, key: "once" }, "sign", [])).toBe("need.file");
  expect(missing({ ...draft, key: "y" }, "sign", [yubikey])).toBe("need.helper");
  expect(missing({ ...draft, key: "y" }, "sign", [{ ...yubikey, online: true }])).toBeNull();
  const ready = { ...draft, key: "k", passphrase: "x" };
  const lock = { ...ready, lock: true };
  expect(missing(lock, "certify", [stored])).toBe("need.lock");
  expect(missing({ ...lock, ownerPassword: "w" }, "certify", [stored])).toBeNull();
  expect(missing({ ...lock, lockFor: "open", ownerPassword: "w" }, "sign", [stored])).toBe("need.lock");
  expect(missing({ ...lock, lockFor: "both", openPassword: "o" }, "sign", [stored])).toBe("need.lock");
  const show = { name: false, date: false, reason: true, location: false, issuer: false };
  expect(missing({ ...ready, show }, "sign", [stored])).toBe("need.art");
  expect(missing({ ...ready, show, visible: false }, "sign", [stored])).toBeNull();
  expect(missing(draft, "timestamp", [])).toBeNull();
});

test("a lock against editing leaves the file readable", () => {
  const typed = { ...draft, openPassword: "o", ownerPassword: "w" };
  expect(lockOf(typed, "sign")).toEqual({
    open_password: "",
    owner_password: "w",
    allow_print: "high",
    allow_copy: true,
    allow_changes: "none",
  });
  expect(lockOf({ ...typed, lockFor: "open" }, "sign")).toMatchObject({
    open_password: "o",
    owner_password: "",
    allow_changes: "any",
  });
  expect(lockOf({ ...typed, lockFor: "both" }, "sign")).toMatchObject({
    open_password: "o",
    owner_password: "w",
  });
});

test("the lock follows the certification until a limit is chosen", () => {
  const certify = { ...draft, ownerPassword: "w" };
  const changes = (patch: Partial<typeof draft>) => lockOf({ ...certify, ...patch }, "certify").allow_changes;
  expect(changes({ permission: 2 })).toBe("forms");
  expect(changes({ permission: 3 })).toBe("comments");
  expect(changes({ permission: 3, final: true })).toBe("none");
  expect(changes({ final: true, allow: { ...draft.allow, changes: "any" } })).toBe("any");
});

test("warns when the lock allows what would spoil the signature", () => {
  const wide = (task: "sign" | "certify", patch: Partial<typeof draft>) =>
    lockTooWide({ ...draft, ...patch }, task);
  const allow = (changes: "none" | "pages" | "forms" | "comments") => ({ ...draft.allow, changes });
  expect(wide("certify", {})).toBe(false);
  expect(wide("certify", { allow: allow("comments") })).toBe(true);
  expect(wide("certify", { allow: allow("comments"), permission: 3 })).toBe(false);
  expect(wide("sign", { allow: allow("comments") })).toBe(false);
  expect(wide("sign", { allow: allow("forms"), final: true })).toBe(true);
  expect(wide("sign", { allow: allow("pages") })).toBe(true);
});

test("a field that earlier signatures cover cannot lock the document", () => {
  const signed = { ...facts, signatures: [{ field: "A", kind: "signature" }] } as Facts;
  expect(blocks({ ...draft, field: "Buyer" }, facts, true).final).toBeNull();
  expect(blocks({ ...draft, field: "Buyer" }, signed, true).final).toBe("blocked.field.final");
  expect(blocks(draft, signed, true).final).toBeNull();
});

test("a lock and PDF/A exclude each other", () => {
  expect(blocks({ ...draft, lock: true }, facts, true)).toEqual({
    final: null,
    lock: null,
    pdfa: "blocked.lock.pdfa",
  });
  expect(blocks({ ...draft, pdfa: "2b" }, facts, true).lock).toBe("blocked.pdfa.lock");
  expect(blocks(draft, facts, false).pdfa).toBe("blocked.checker.pdfa");
});

test("layout follows what there is to show", () => {
  expect(effectiveLayout(draft)).toBe("text");
  expect(effectiveLayout({ ...draft, art })).toBe("side");
  const show = { name: false, date: false, reason: false, location: false, issuer: false };
  expect(effectiveLayout({ ...draft, art, show })).toBe("graphic");
});

test("secrets do not travel to the next document", () => {
  const next = carryOver({
    ...draft,
    art,
    key: "k",
    passphrase: "p",
    final: true,
    lock: true,
    openPassword: "o",
    ownerPassword: "w",
    file: { name: "n", data: "d" },
  });
  expect(next).toMatchObject({
    key: "k",
    art,
    passphrase: "",
    openPassword: "",
    ownerPassword: "",
    file: null,
    final: false,
    lock: false,
  });
});

test("a one-time file is sent instead of a stored key", () => {
  const once = { ...draft, key: "once", passphrase: "p", file: { name: "a.p12", data: "AAAA" } };
  const request = signRequest(once, "sign", { page: 0, rect: [1, 2, 3, 4] }, "", "UTC");
  expect(request.key).toEqual({ id: "", passphrase: "p", p12: "AAAA" });
  expect(request.lock).toBeNull();
});

test("the frame stays on its page", () => {
  const page = { width: 300, height: 200 };
  expect(clampFrame({ page: 0, x: -20, y: 500, width: 9000, height: 1 }, page)).toEqual({
    page: 0,
    x: 0,
    y: 182,
    width: 300,
    height: 18,
  });
  const first = firstFrame(2, page);
  expect(first.x + first.width).toBeLessThanOrEqual(300);
});

test("ink is lifted off unevenly lit paper", () => {
  const [width, height] = [120, 60];
  const pixels = new Uint8ClampedArray(width * height * 4);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const ink = y >= 28 && y < 32 && x > 20 && x < 100;
      const paper = 235 - x; // from bright to shadow
      pixels.set(ink ? [30, 40, 110, 255] : [paper, paper, paper, 255], (y * width + x) * 4);
    }
  }
  liftInk(pixels, width, height);
  const alpha = (x: number, y: number) => pixels[(y * width + x) * 4 + 3];
  expect(alpha(50, 30)).toBeGreaterThan(200);
  expect(alpha(5, 5)).toBe(0);
  expect(alpha(115, 50)).toBeLessThan(20);
  const box = inkBounds(pixels, width, height);
  expect(box.x).toBeGreaterThan(10);
  expect(box.height).toBeLessThan(20);
});
