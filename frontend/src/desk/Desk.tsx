import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ApiError,
  api,
  type Credential,
  type DocumentInfo,
  type EmptyField,
  type Facts,
  followJob,
  type Job,
  type Opened,
  type Outcome,
  type Tsa,
  uploadDocument,
} from "../api";
import { lookup, useLanguage } from "../i18n";
import { timezone, useSession } from "../session";
import { Button, Dialog, Icon, Notice, PasswordField, Problem, Segments, useAction } from "../ui/controls";
import { DropZone, PasswordGate } from "./DropZone";
import {
  appearanceOf,
  carryOver,
  clampFrame,
  type Draft,
  firstFrame,
  lockOf,
  missing,
  newDraft,
  signRequest,
  type Task,
} from "./options";
import { FocusHeading, SignPanel, TimestampPanel } from "./Panel";
import { openPdf, type PDFDocumentProxy, type PDFPageProxy, toPdfRect, toViewRect } from "./pdf";
import { type Done, ResultPanel, VerifyPanel } from "./Results";
import { SignatureFrame, useSvgUrl } from "./SignatureFrame";
import { type PageSize, Viewer } from "./Viewer";

type Show = (document: DocumentInfo, facts: Facts, password: string) => Promise<void>;

interface OpenDocument {
  document: DocumentInfo;
  facts: Facts;
  password: string;
  pdf: PDFDocumentProxy;
  pages: PDFPageProxy[];
}

async function load(document: DocumentInfo, facts: Facts, password: string): Promise<OpenDocument> {
  const pdf = await openPdf(document.id, password).promise;
  const pages = await Promise.all(
    Array.from({ length: pdf.numPages }, (_, index) => pdf.getPage(index + 1)),
  );
  return { document, facts, password, pdf, pages };
}

export default function Desk({ active }: { active: boolean }) {
  const { start } = useSession();
  const [progress, setProgress] = useState<number | null>(null);
  const [openError, setOpenError] = useState<unknown>(null);
  const [locked, setLocked] = useState<Opened | null>(null);
  const [open, setOpen] = useState<OpenDocument | null>(null);
  const [draft, setDraft] = useState<Draft>(() => newDraft(start));

  const show = useCallback(async (document: DocumentInfo, facts: Facts, password: string) => {
    const next = await load(document, facts, password);
    setLocked(null);
    setOpen((previous) => {
      void previous?.pdf.loadingTask.destroy();
      return next;
    });
  }, []);

  const receive = async (file: File) => {
    setOpenError(null);
    setProgress(0);
    try {
      const opened = await uploadDocument(file, setProgress);
      setProgress(1);
      if (opened.facts) await show(opened.document, opened.facts, "");
      else setLocked(opened);
    } catch (error) {
      setOpenError(error instanceof ApiError ? error : new ApiError("pdf_damaged"));
    } finally {
      setProgress(null);
    }
  };

  const discard = (id: string) => void api.remove(`/documents/${id}`).catch(() => undefined);

  if (locked) {
    return (
      <PasswordGate
        name={locked.document.name}
        onCancel={() => {
          discard(locked.document.id);
          setLocked(null);
        }}
        onSubmit={async (password) => {
          const opened = await api.post<Opened>(`/documents/${locked.document.id}/open`, { password });
          if (opened.facts) await show(opened.document, opened.facts, password);
        }}
      />
    );
  }
  if (!open) return <DropZone progress={progress} error={openError} onFile={receive} />;
  return (
    <Workspace
      active={active}
      open={open}
      draft={draft}
      setDraft={setDraft}
      show={show}
      onClose={() => {
        discard(open.document.id);
        void open.pdf.loadingTask.destroy();
        setOpen(null);
        setDraft(carryOver);
      }}
    />
  );
}

const DONE: Record<Exclude<Task, "verify">, Done> = {
  sign: "signed",
  certify: "certified",
  timestamp: "timestamped",
};

function Workspace({
  active,
  open,
  draft,
  setDraft,
  show,
  onClose,
}: {
  active: boolean;
  open: OpenDocument;
  draft: Draft;
  setDraft: (update: (draft: Draft) => Draft) => void;
  show: Show;
  onClose: () => void;
}) {
  const { t } = useLanguage();
  const { start } = useSession();
  const { document, facts, pages, password } = open;
  const [task, setTask] = useState<Task>("sign");
  const [side, setSide] = useState<"document" | "options">("document");
  const [credentials, setCredentials] = useState<Credential[]>([]);
  const [tsas, setTsas] = useState<Tsa[]>([]);
  const [job, setJob] = useState<Job | null>(null);
  const [result, setResult] = useState<{ outcome: Outcome; done: Done } | null>(null);
  const [downloaded, setDownloaded] = useState(false);
  const [asked, setAsked] = useState(false);
  const [leaving, setLeaving] = useState(false);
  const [goTo, setGoTo] = useState<{ page: number; y: number } | null>(null);
  const action = useAction();
  const stop = useRef<AbortController | null>(null);

  const change = useCallback(
    (patch: Partial<Draft>) => {
      setAsked(false);
      setDraft((current) => ({ ...current, ...patch }));
    },
    [setDraft],
  );

  // Certificates and providers can change on the other pages while a document is open.
  const waitsForHelper = credentials.some((c) => c.id === draft.key && c.kind === "device" && !c.online);
  useEffect(() => {
    if (!active) return;
    let alive = true;
    const refresh = async () => {
      try {
        const [keys, providers] = await Promise.all([
          api.get<Credential[]>("/credentials"),
          api.get<Tsa[]>("/tsa"),
        ]);
        if (!alive) return;
        setCredentials(keys);
        setTsas(providers);
        setDraft((current) => {
          if (current.key && (current.key === "once" || keys.some((k) => k.id === current.key))) {
            return current;
          }
          const usable = keys.filter((k) => k.certificate.validity !== "expired");
          const first = usable.find((k) => k.online !== false) ?? usable[0];
          return { ...current, key: first?.id ?? "" };
        });
      } catch {
        // Shown when the person acts; a background refresh stays quiet.
      }
    };
    void refresh();
    const timer = waitsForHelper ? setInterval(refresh, 4000) : undefined;
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [active, waitsForHelper, setDraft]);

  const showField = (field: EmptyField) => {
    const page = field.page === null ? undefined : pages[field.page];
    if (page && field.page !== null) setGoTo({ page: field.page, y: toViewRect(page, field.rect).y });
  };

  // A new document starts with its own empty field, or a frame on the last page.
  // biome-ignore lint/correctness/useExhaustiveDependencies: only when the document changes
  useEffect(() => {
    const field = facts.empty_fields.find((candidate) => candidate.visible);
    const last = pages.length - 1;
    const view = pages[last]?.getViewport({ scale: 1 });
    const frame = view ? firstFrame(last, view) : null;
    change({
      field: field?.name ?? "",
      frame,
      ...(facts.can.lock ? { lock: false } : {}),
      ...(facts.can.pdfa ? { pdfa: "" as const } : {}),
    });
    if (field) showField(field);
    else if (!facts.can.sign && frame) setGoTo({ page: last, y: frame.y });
  }, [document.id]);

  const signing = task === "sign" || task === "certify";
  const obstacle = task === "verify" ? "" : facts.can[task];
  const repair = facts.needs_repair;
  const signed = facts.signatures.filter((item) => item.kind !== "timestamp").length;
  const need = signing ? missing(draft, task, credentials) : task === "timestamp" && !tsas.length ? "error.tsa_missing" : null;
  const working = job !== null;

  const preview = usePreview(draft, task, open, signing && !obstacle && !working && !result);

  const follow = async (path: string, body: unknown, done: Done | null, nextPassword: string) => {
    const control = new AbortController();
    stop.current = control;
    setSide("options");
    try {
      const started = await api.post<Job>(path, body);
      const outcome = await followJob(started, setJob, control.signal);
      if (done) {
        setResult({ outcome, done });
        setDownloaded(false);
      }
      await show(outcome.document, outcome.facts, nextPassword);
    } finally {
      setJob(null);
      stop.current = null;
    }
  };

  const act = () => {
    if (need) {
      setAsked(true);
      setSide("options");
      requestAnimationFrame(() => focusMissing(need));
      return;
    }
    void action.run(async () => {
      if (task === "timestamp") {
        await follow(
          `/documents/${document.id}/timestamp`,
          { tsa: draft.tsa, digest: draft.digest, ltv: draft.ltv, password, timezone },
          "timestamped",
          password,
        );
        return;
      }
      if (task !== "sign" && task !== "certify") return;
      const lock = lockOf(draft, task);
      const { frame } = draft;
      const page = frame && pages[frame.page];
      const place =
        draft.visible && !draft.field && frame && page
          ? { page: frame.page, rect: toPdfRect(page, frame) }
          : null;
      await follow(
        `/documents/${document.id}/sign`,
        signRequest(draft, task, place, password, timezone),
        DONE[task],
        draft.lock ? lock.owner_password || lock.open_password : password,
      );
      setDraft(carryOver);
    });
  };

  const cancel = () => {
    if (job) void api.remove(`/jobs/${job.id}`).catch(() => undefined);
  };

  const unsaved = result !== null && !downloaded;
  useEffect(() => {
    if (!unsaved) return;
    const warn = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [unsaved]);
  const close = () => (unsaved ? setLeaving(true) : onClose());

  const overlay = (index: number, size: PageSize, scale: number) => {
    if (!signing || !draft.visible || obstacle || result || working) return null;
    if (draft.field) {
      const field = facts.empty_fields.find((f) => f.name === draft.field);
      const page = pages[index];
      if (!field?.visible || field.page !== index || !page) return null;
      const box = toViewRect(page, field.rect);
      return (
        <div
          className="frame fixed"
          style={{
            left: box.x * scale,
            top: box.y * scale,
            width: box.width * scale,
            height: box.height * scale,
          }}
        >
          {preview && <img src={preview} alt="" />}
        </div>
      );
    }
    const { frame } = draft;
    if (!frame || frame.page !== index) return null;
    return (
      <SignatureFrame
        frame={clampFrame(frame, size)}
        size={size}
        scale={scale}
        preview={preview}
        onChange={(next) => change({ frame: next })}
        onOtherPage={(x, y) => {
          const target = window.document
            .elementsFromPoint(x, y)
            .find((element) => element instanceof HTMLElement && element.dataset.page !== undefined);
          if (!(target instanceof HTMLElement)) return false;
          const number = Number(target.dataset.page);
          const view = pages[number]?.getViewport({ scale: 1 });
          if (number === index || !view) return false;
          const box = target.getBoundingClientRect();
          change({
            frame: clampFrame(
              {
                ...frame,
                page: number,
                x: (x - box.left) / scale - frame.width / 2,
                y: (y - box.top) / scale - frame.height / 2,
              },
              view,
            ),
          });
          return true;
        }}
      />
    );
  };

  const changeDraft = (patch: Partial<Draft>) => {
    if (patch.frame && patch.frame.page !== draft.frame?.page) {
      setGoTo({ page: patch.frame.page, y: patch.frame.y });
    }
    const field = facts.empty_fields.find((candidate) => candidate.name === patch.field);
    if (field) showField(field);
    change(patch);
  };

  return (
    <main className="desk" data-side={side}>
      <Viewer key={document.id} pdf={open.pdf} pages={pages} goTo={goTo}>
        {overlay}
      </Viewer>

      <aside className="panel" aria-label={t(result ? "tab.result" : "tab.options")}>
        <header className="doc-head">
          <div>
            <h1 className="file-name" title={document.name}>
              {document.name}
            </h1>
            <p className="help">
              {[
                t("doc.pages", { count: pages.length }),
                facts.locked && t("doc.locked"),
                facts.pdfa && `PDF/A-${facts.pdfa}`,
                signed > 0 && t("doc.signatures", { count: signed }),
              ]
                .filter(Boolean)
                .join(" · ")}
            </p>
          </div>
          <button type="button" className="icon" aria-label={t("doc.close")} disabled={working} onClick={close}>
            <Icon name="close" />
          </button>
        </header>

        {working && <Working job={job} onCancel={cancel} />}

        {!working && result && (
          <ResultPanel
            outcome={result.outcome}
            done={result.done}
            onNew={close}
            onAgain={() => {
              setResult(null);
              setTask(facts.can.sign ? "timestamp" : "sign");
            }}
          />
        )}

        {!working && !result && (
          <>
            <Segments
              className="tasks"
              label={t("nav.desk")}
              value={task}
              options={(["sign", "certify", "timestamp", "verify"] as const).map((value) => ({
                value,
                label: t(`task.${value}`),
              }))}
              onChange={(next) => {
                action.clear();
                setAsked(false);
                setTask(next);
              }}
            />
            <p className="lead">{t(`task.${task}Lead`)}</p>
            {facts.dynamic_form && <Notice tone="warn">{t("doc.xfa")}</Notice>}

            {task === "verify" ? (
              <VerifyPanel id={document.id} password={password} facts={facts} />
            ) : repair ? (
              <Notice tone="warn">
                <p>{t("doc.repair")}</p>
                <p>{t("doc.repairNote")}</p>
                <Button
                  onClick={() =>
                    void action.run(() =>
                      follow(`/documents/${document.id}/repair`, { password }, null, password),
                    )
                  }
                >
                  {t("doc.repairAction")}
                </Button>
              </Notice>
            ) : obstacle ? (
              <Notice tone="warn">
                {task === "certify" && obstacle === "already_signed"
                  ? t("blocked.already_signed.certify")
                  : lookup(t, `error.${obstacle}`, "error.unknown", { code: obstacle })}
                {obstacle === "owner_password" && <EditUnlock document={document} show={show} />}
              </Notice>
            ) : task === "timestamp" ? (
              <TimestampPanel {...{ task, facts, draft, credentials, tsas }} change={changeDraft} />
            ) : (
              <SignPanel {...{ task, facts, draft, credentials, tsas }} change={changeDraft} />
            )}
            <Problem error={action.error} />
          </>
        )}
      </aside>

      <footer className="action-bar">
        <Segments
          className="sides"
          label={t("tab.document")}
          value={side}
          options={[
            { value: "document", label: t("tab.document") },
            { value: "options", label: t(result ? "tab.result" : "tab.options") },
          ]}
          onChange={setSide}
        />
        {result && !working && (
          <a
            className="button main"
            href={`/api/documents/${result.outcome.document.id}/file?download=true`}
            download={result.outcome.document.name}
            onClick={() => setDownloaded(true)}
          >
            {t("result.download")}
          </a>
        )}
        {!result && !working && task !== "verify" && !obstacle && (
          <>
            {asked && need && (
              <p className="need" role="alert">
                {t(need)}
              </p>
            )}
            <Button look="main" busy={action.busy} onClick={act}>
              {t(`go.${task}`)}
            </Button>
          </>
        )}
      </footer>

      {leaving && result && (
        <Dialog title={t("result.new")} onClose={() => setLeaving(false)}>
          <p>{t("result.downloadNote", { minutes: start.retention_minutes })}</p>
          <div className="row">
            <a
              className="button main"
              href={`/api/documents/${result.outcome.document.id}/file?download=true`}
              download={result.outcome.document.name}
              onClick={() => {
                setDownloaded(true);
                setLeaving(false);
              }}
            >
              {t("result.download")}
            </a>
            <Button look="danger" onClick={onClose}>
              {t("doc.close")}
            </Button>
          </div>
        </Dialog>
      )}
    </main>
  );
}

function focusMissing(need: string) {
  const selector = {
    "need.passphrase": 'input[name="passphrase"]',
    "need.file": "#need-file",
    "need.lock": ".indent .with-button input",
    "need.art": ".art-button",
  }[need];
  const panel = window.document.querySelector(".panel");
  const fields = [...(panel?.querySelectorAll<HTMLElement>(selector ?? "select") ?? [])];
  // Of the two passwords a lock can have, go to the one still empty.
  const target = fields.find((field) => field instanceof HTMLInputElement && !field.value) ?? fields[0];
  target?.focus();
  target?.scrollIntoView({ block: "center" });
}

/** An edit-locked document opens without its password, so ask for it only when it is needed. */
function EditUnlock({ document, show }: { document: DocumentInfo; show: Show }) {
  const { t } = useLanguage();
  const [password, setPassword] = useState("");
  const action = useAction();
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        void action.run(async () => {
          const opened = await api
            .post<Opened>(`/documents/${document.id}/open`, { password })
            .catch((error: unknown) => {
              const wrong = error instanceof ApiError && error.code === "password_wrong";
              throw wrong ? new ApiError("edit_password_wrong") : error;
            });
          if (!opened.facts?.owner) throw new ApiError("edit_password_wrong");
          await show(opened.document, opened.facts, password);
        });
      }}
    >
      <PasswordField
        label={t("lock.owner")}
        maxLength={1024}
        required
        value={password}
        onChange={setPassword}
      />
      <Problem error={action.error} />
      <Button type="submit" busy={action.busy}>
        {t("lock.unlock")}
      </Button>
    </form>
  );
}

function Working({ job, onCancel }: { job: Job; onCancel: () => void }) {
  const { t } = useLanguage();
  const waiting = job.stage === "waiting_for_key";
  return (
    <section className="working">
      <FocusHeading>{lookup(t, `stage.${job.stage}`, "stage.starting")}</FocusHeading>
      <div role="status" className="sr-only">
        {lookup(t, `stage.${job.stage}`, "stage.starting")}
      </div>
      {waiting ? (
        <>
          <p>{t("wait.key")}</p>
          <p className="help">{t("wait.code")}</p>
          <p className="match-code">{job.code || "…"}</p>
        </>
      ) : (
        <progress aria-hidden="true" />
      )}
      <Button onClick={onCancel}>{t("common.cancel")}</Button>
    </section>
  );
}

/** The server draws the preview with the code that draws the real thing. */
function usePreview(draft: Draft, task: Task, open: OpenDocument, wanted: boolean): string {
  const [svg, setSvg] = useState("");
  const field = open.facts.empty_fields.find((f) => f.name === draft.field);
  const size = field
    ? { width: field.rect[2] - field.rect[0], height: field.rect[3] - field.rect[1] }
    : draft.frame;
  const rotate = field?.page != null ? (open.pages[field.page]?.rotate ?? 0) : 0;
  const width = Math.round((rotate % 180 ? size?.height : size?.width) ?? 0);
  const height = Math.round((rotate % 180 ? size?.width : size?.height) ?? 0);
  const body = useMemo(
    () =>
      JSON.stringify({
        appearance: appearanceOf(draft),
        width,
        height,
        key: draft.key === "once" ? "" : draft.key,
        reason: draft.reason.trim(),
        location: draft.location.trim(),
        timezone,
        certify: task === "certify",
      }),
    [draft, width, height, task],
  );
  const on = wanted && draft.visible && width > 4 && height > 4;
  useEffect(() => {
    if (!on) return;
    const control = new AbortController();
    const timer = setTimeout(() => {
      api
        .text("/appearance/preview", JSON.parse(body), control.signal)
        .then(setSvg)
        .catch(() => undefined);
    }, 120);
    return () => {
      clearTimeout(timer);
      control.abort();
    };
  }, [body, on]);
  return useSvgUrl(svg);
}
