export interface Failure {
  code: string;
  params: Record<string, unknown>;
}

export class ApiError extends Error {
  constructor(
    readonly code: string,
    readonly params: Record<string, unknown> = {},
    readonly status = 0,
  ) {
    super(code);
  }
}

export interface Start {
  setup_needed: boolean;
  signed_in: boolean;
  language: "th" | "en";
  version: string;
  totp: boolean;
  level: Level;
  timezone: string;
  max_upload_mb: number;
  retention_minutes: number;
  fonts: string[];
  pdfa: boolean;
  helper: string[];
}

export type Level = "b" | "t" | "lt" | "lta";

export interface Certificate {
  subject: string;
  organization: string;
  issuer: string;
  serial: string;
  not_before: string;
  not_after: string;
  validity: "ok" | "expiring" | "expired" | "not_yet";
  key: string;
  sha256: string;
  self_signed: boolean;
  is_ca: boolean;
  can_sign_documents: boolean;
  revocation: boolean;
}

export interface Credential {
  id: string;
  label: string;
  kind: "p12" | "self_signed" | "device";
  slot: string | null;
  online: boolean | null;
  certificate: Certificate;
  chain: Certificate[];
  chain_complete: boolean;
}

export interface Art {
  id: string;
  width: number;
  height: number;
  svg: string;
  dropped?: string[];
}

export interface SavedArt extends Art {
  label: string;
  kind: string;
}

export interface DocumentInfo {
  id: string;
  name: string;
  size: number;
  sha256: string;
}

export interface EmptyField {
  name: string;
  page: number | null;
  rect: [number, number, number, number];
  visible: boolean;
}

export interface Facts {
  pages: { box: [number, number, number, number]; rotate: number }[];
  locked: boolean;
  owner: boolean;
  pdfa: string;
  dynamic_form: boolean;
  needs_repair: boolean;
  signatures: { field: string; kind: string }[];
  empty_fields: EmptyField[];
  certified: number | null;
  can: Record<"sign" | "certify" | "timestamp" | "lock" | "pdfa", string>;
}

export interface Opened {
  document: DocumentInfo;
  facts: Facts | null;
  password: "ok" | "needed";
}

export type Verdict = "valid" | "untrusted" | "revoked" | "altered" | "broken" | "unknown";

export interface Signature {
  field: string;
  kind: "signature" | "certification" | "timestamp";
  verdict: Verdict;
  reason: string;
  format?: string;
  reason_given?: string;
  location?: string;
  claimed_time?: string | null;
  timestamp?: { time: string; by: string; trusted?: boolean } | null;
  changes?: "none" | "evidence" | "forms" | "annotations" | "other";
  level?: Level;
  digest?: string;
  own?: boolean;
  permission?: number;
  certificate?: Certificate;
  chain?: Certificate[];
}

export interface PdfaCheck {
  flavour: string;
  conforms: boolean;
  findings: { rule: string; message: string; count: number }[];
}

export interface Report {
  bytes_kept: boolean;
  pages: { same: boolean; pages: number; compared: number };
  changes?: { level: string; text: string }[];
  warnings?: string[];
  signatures?: Signature[];
  pdfa?: PdfaCheck | null;
}

export interface Outcome {
  document: DocumentInfo;
  facts: Facts;
  report: Report;
}

export interface Job {
  id: string;
  state: "running" | "done" | "failed";
  stage: string;
  code: string;
  result: Outcome | null;
  error: Failure | null;
}

export interface Tsa {
  id: string;
  label: string;
  url: string;
  username: string;
}

export interface TsaTest {
  elapsed_ms: number;
  status: string;
  chain: Certificate[];
  root: string;
}

export interface Device {
  id: string;
  name: string;
  seen: number;
  online: boolean;
}

export interface AuditEntry {
  id: number;
  at: number;
  event: string;
  address: string;
  detail: Record<string, unknown>;
}

let onSignedOut: () => void = () => undefined;
export function whenSignedOut(handler: () => void): void {
  onSignedOut = handler;
}

async function failure(response: Response): Promise<ApiError> {
  let body: Partial<Failure> = {};
  try {
    body = (await response.json()) as Partial<Failure>;
  } catch {
    // Not our JSON: the proxy answered, or the connection broke.
  }
  const code = body.code ?? (response.status >= 500 ? "offline" : "unknown");
  if (response.status === 401 && code === "login_needed") onSignedOut();
  return new ApiError(code, body.params ?? { code: response.status }, response.status);
}

async function send(method: string, path: string, init: RequestInit = {}): Promise<Response> {
  let response: Response;
  try {
    response = await fetch(`/api${path}`, {
      method,
      credentials: "same-origin",
      ...init,
      headers: { "X-Prathap": "1", ...init.headers },
    });
  } catch {
    throw new ApiError("offline");
  }
  if (!response.ok) throw await failure(response);
  return response;
}

const json = (body: unknown): RequestInit => ({
  body: JSON.stringify(body),
  headers: { "Content-Type": "application/json" },
});

export const api = {
  get: async <T>(path: string): Promise<T> => (await send("GET", path)).json() as Promise<T>,
  post: async <T>(path: string, body: unknown = {}): Promise<T> =>
    (await send("POST", path, json(body))).json() as Promise<T>,
  patch: async <T>(path: string, body: unknown): Promise<T> =>
    (await send("PATCH", path, json(body))).json() as Promise<T>,
  remove: async (path: string): Promise<void> => {
    await send("DELETE", path);
  },
  text: async (path: string, body: unknown, signal?: AbortSignal): Promise<string> =>
    (await send("POST", path, { ...json(body), signal: signal ?? null })).text(),
  blob: async (path: string, body: unknown): Promise<Blob> =>
    (await send("POST", path, json(body))).blob(),
  art: async (kind: string, body: Blob | string, font = ""): Promise<Art> => {
    const query = new URLSearchParams({ kind, font });
    return (await send("POST", `/art?${query}`, { body })).json() as Promise<Art>;
  },
};

/** Upload with progress, which fetch cannot report. */
export function uploadDocument(file: File, onProgress: (share: number) => void): Promise<Opened> {
  return new Promise((resolve, reject) => {
    const request = new XMLHttpRequest();
    request.open("POST", `/api/documents?name=${encodeURIComponent(file.name)}`);
    request.setRequestHeader("X-Prathap", "1");
    request.setRequestHeader("Content-Type", "application/pdf");
    request.responseType = "json";
    request.upload.onprogress = (event) => {
      if (event.lengthComputable) onProgress(event.loaded / event.total);
    };
    request.onerror = () => reject(new ApiError("offline"));
    request.onload = () => {
      const body = request.response as (Opened & Partial<Failure>) | null;
      if (request.status === 200 && body) {
        resolve(body);
        return;
      }
      const code = body?.code ?? "offline";
      if (code === "login_needed") onSignedOut();
      reject(new ApiError(code, body?.params, request.status));
    };
    request.send(file);
  });
}

export async function followJob(
  started: Job,
  onChange: (job: Job) => void,
  signal: AbortSignal,
): Promise<Outcome> {
  let job = started;
  let misses = 0;
  while (true) {
    onChange(job);
    if (job.state === "done" && job.result) return job.result;
    if (job.state === "failed") {
      throw new ApiError(job.error?.code ?? "unknown", job.error?.params);
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
    if (signal.aborted) throw new ApiError("cancelled");
    try {
      job = await api.get<Job>(`/jobs/${job.id}`);
      misses = 0;
    } catch (error) {
      // A phone that locks its screen drops a request or two; the job goes on.
      misses += 1;
      if (!(error instanceof ApiError) || error.code !== "offline" || misses > 10) throw error;
    }
  }
}

export async function toBase64(file: Blob): Promise<string> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let text = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    text += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(text);
}

export function saveBlob(blob: Blob, name: string): void {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 60_000);
}
