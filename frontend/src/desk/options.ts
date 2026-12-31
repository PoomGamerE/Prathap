import type { Credential, Facts, Level, Start } from "../api";
import type { Key } from "../i18n";

export type Task = "sign" | "certify" | "timestamp" | "verify";
/** What the password is asked for: changing the file, opening it, or both with one each. */
export type LockFor = "edit" | "open" | "both";
export type Layout = "side" | "below" | "graphic" | "text";

/** Position on a page as the reader sees it: points at 100 %, from the top left corner. */
export interface Frame {
  page: number;
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface Draft {
  key: string;
  passphrase: string;
  file: { data: string; name: string } | null;
  visible: boolean;
  field: string;
  frame: Frame | null;
  layout: Layout;
  art: { id: string; svg: string; width: number; height: number } | null;
  show: { name: boolean; date: boolean; reason: boolean; location: boolean; issuer: boolean };
  border: boolean;
  english: boolean;
  displayName: string;
  permission: 1 | 2 | 3;
  level: Level;
  tsa: string;
  digest: "sha256" | "sha384" | "sha512";
  format: "pades" | "cms";
  reason: string;
  location: string;
  contact: string;
  lock: boolean;
  lockFor: LockFor;
  openPassword: string;
  ownerPassword: string;
  allow: { print: boolean; copy: boolean; fill: boolean; annotate: boolean };
  pdfa: "" | "2b" | "3b";
  ltv: boolean;
}

/** The `key` value that stands for "a file used once and never stored". */
export const ONE_TIME = "once";

export function newDraft(start: Pick<Start, "level" | "language">): Draft {
  return {
    key: "",
    passphrase: "",
    file: null,
    visible: true,
    field: "",
    frame: null,
    layout: "side",
    art: null,
    show: { name: true, date: true, reason: true, location: false, issuer: false },
    border: false,
    english: start.language === "en",
    displayName: "",
    permission: 2,
    level: start.level,
    tsa: "",
    digest: "sha256",
    format: "pades",
    reason: "",
    location: "",
    contact: "",
    lock: false,
    lockFor: "edit",
    openPassword: "",
    ownerPassword: "",
    allow: { print: true, copy: true, fill: false, annotate: false },
    pdfa: "",
    ltv: true,
  };
}

/** Keep choices that still make sense for the next document; drop secrets and positions. */
export function carryOver(draft: Draft): Draft {
  return {
    ...draft,
    passphrase: "",
    file: null,
    field: "",
    frame: null,
    lock: false,
    openPassword: "",
    ownerPassword: "",
    pdfa: "",
  };
}

export function hasText(draft: Draft): boolean {
  const { show } = draft;
  return (
    show.name ||
    show.date ||
    show.issuer ||
    (show.reason && draft.reason.trim() !== "") ||
    (show.location && draft.location.trim() !== "")
  );
}

export function effectiveLayout(draft: Draft): Layout {
  if (!draft.art) return "text";
  return hasText(draft) ? draft.layout : "graphic";
}

/** What still has to be filled in, as the text shown beside the main button. */
export function missing(draft: Draft, task: Task, credentials: Credential[]): Key | null {
  if (task === "verify" || task === "timestamp") return null;
  if (draft.key === ONE_TIME) {
    if (!draft.file) return "need.file";
  } else {
    const credential = credentials.find((c) => c.id === draft.key);
    if (!credential) return "need.key";
    if (credential.kind === "device") {
      if (!credential.online) return "need.helper";
    } else if (!draft.passphrase) return "need.passphrase";
  }
  if (draft.visible && !draft.art && !hasText(draft)) return "need.art";
  if (draft.lock) {
    const lock = lockOf(draft, task);
    if (draft.lockFor !== "edit" && !lock.open_password) return "need.lock";
    if (draft.lockFor !== "open" && !lock.owner_password) return "need.lock";
  }
  return null;
}

export interface Blocks {
  lock: Key | null;
  pdfa: Key | null;
}

/** Combinations that cannot work, each with the sentence that explains it. */
export function blocks(draft: Draft, facts: Facts, checker: boolean): Blocks {
  const reason = (what: "lock" | "pdfa"): Key | null => {
    const code = facts.can[what];
    if (code === "already_signed") return `blocked.already_signed.${what}`;
    if (what === "lock" && code === "owner_password") return "blocked.owner_password.lock";
    if (what === "pdfa" && code === "locked") return "blocked.locked.pdfa";
    return null;
  };
  return {
    lock: reason("lock") ?? (draft.pdfa ? "blocked.pdfa.lock" : null),
    pdfa:
      reason("pdfa") ??
      (checker ? null : "blocked.checker.pdfa") ??
      (draft.lock ? "blocked.lock.pdfa" : null),
  };
}

export function appearanceOf(draft: Draft) {
  return {
    layout: effectiveLayout(draft),
    art: draft.art?.id ?? "",
    language: draft.english ? ("en" as const) : ("th" as const),
    name: draft.show.name,
    date: draft.show.date,
    reason: draft.show.reason,
    location: draft.show.location,
    issuer: draft.show.issuer,
    border: draft.border,
    display_name: draft.displayName.trim(),
  };
}

/** The lock as sent to the server: only the passwords and limits the chosen kind uses. */
export function lockOf(draft: Draft, task: "sign" | "certify") {
  const { lockFor, allow, permission } = draft;
  const limited = lockFor !== "open";
  // Certifying already says what others may add, so the lock follows it instead of contradicting it.
  const certify = task === "certify";
  return {
    open_password: lockFor === "edit" ? "" : draft.openPassword,
    owner_password: limited ? draft.ownerPassword : "",
    allow_print: !limited || allow.print,
    allow_copy: !limited || allow.copy,
    allow_fill: !limited || (certify ? permission >= 2 : allow.fill),
    allow_annotate: !limited || (certify ? permission === 3 : allow.annotate),
  };
}

export function signRequest(
  draft: Draft,
  task: "sign" | "certify",
  place: { page: number; rect: number[] } | null,
  password: string,
  timezone: string,
) {
  const once = draft.key === ONE_TIME;
  return {
    mode: task,
    permission: draft.permission,
    key: {
      id: once ? "" : draft.key,
      passphrase: draft.passphrase,
      p12: once ? (draft.file?.data ?? "") : "",
    },
    level: draft.format === "cms" && (draft.level === "lt" || draft.level === "lta") ? "t" : draft.level,
    digest: draft.digest,
    format: draft.format,
    reason: draft.reason.trim(),
    location: draft.location.trim(),
    contact: draft.contact.trim(),
    field: draft.field ? { existing: draft.field } : place,
    appearance: draft.visible ? appearanceOf(draft) : null,
    tsa: draft.tsa,
    lock: draft.lock ? lockOf(draft, task) : null,
    pdfa: draft.pdfa,
    password,
    timezone,
  };
}

export function clampFrame(frame: Frame, page: { width: number; height: number }): Frame {
  const width = Math.min(Math.max(frame.width, 36), page.width);
  const height = Math.min(Math.max(frame.height, 18), page.height);
  return {
    page: frame.page,
    width,
    height,
    x: Math.min(Math.max(frame.x, 0), page.width - width),
    y: Math.min(Math.max(frame.y, 0), page.height - height),
  };
}

/** Bottom right, where signatures usually go, sized for a signature beside three lines. */
export function firstFrame(page: number, size: { width: number; height: number }): Frame {
  const width = Math.min(250, size.width * 0.48);
  const height = Math.min(80, size.height * 0.2);
  return clampFrame(
    { page, width, height, x: size.width - width - 48, y: size.height - height - 64 },
    size,
  );
}
