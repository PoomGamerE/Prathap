import { useRef, useState } from "react";
import { useT } from "../i18n";
import { useSession } from "../session";
import { Button, PasswordField, Problem, useAction } from "../ui/controls";

export function DropZone({
  progress,
  error,
  onFile,
}: {
  /** Share uploaded, or null while nothing is on its way. */
  progress: number | null;
  error: unknown;
  onFile: (file: File) => void;
}) {
  const t = useT();
  const { start } = useSession();
  const picker = useRef<HTMLInputElement>(null);
  const [over, setOver] = useState(false);
  const busy = progress !== null;
  return (
    // biome-ignore lint/a11y/noStaticElementInteractions: dropping is an extra; the button does the same
    <main
      className={`start ${over ? "over" : ""}`}
      onDragOver={(event) => {
        event.preventDefault();
        setOver(true);
      }}
      onDragLeave={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget as Node | null)) setOver(false);
      }}
      onDrop={(event) => {
        event.preventDefault();
        setOver(false);
        const file = event.dataTransfer.files[0];
        if (file && !busy) onFile(file);
      }}
    >
      <div className="sheet">
        <h1>{t(over ? "drop.release" : "drop.title")}</h1>
        <p>{t("drop.lead", { minutes: start.retention_minutes })}</p>
        <input
          ref={picker}
          type="file"
          hidden
          accept="application/pdf,.pdf"
          onChange={(event) => {
            const file = event.target.files?.[0];
            event.target.value = "";
            if (file) onFile(file);
          }}
        />
        {busy ? (
          <div className="progress" role="status">
            <progress max={1} value={progress < 1 ? progress : undefined} aria-hidden="true" />
            <span>
              {progress < 1
                ? t("drop.uploading", { percent: Math.round(progress * 100) })
                : t("drop.reading")}
            </span>
          </div>
        ) : (
          <div className="row">
            <Button look="main" onClick={() => picker.current?.click()}>
              {t("drop.button")}
            </Button>
            <span className="help">{t("drop.limit", { size: start.max_upload_mb })}</span>
          </div>
        )}
        <Problem error={error} />
        <dl className="abilities">
          {(["canSign", "canStamp", "canVerify"] as const).map((key) => (
            <div key={key}>
              <dt>{t(`drop.${key}`)}</dt>
              <dd>{t(`drop.${key}Text`)}</dd>
            </div>
          ))}
        </dl>
      </div>
    </main>
  );
}

export function PasswordGate({
  name,
  onSubmit,
  onCancel,
}: {
  name: string;
  onSubmit: (password: string) => Promise<void>;
  onCancel: () => void;
}) {
  const t = useT();
  const action = useAction();
  const [password, setPassword] = useState("");
  return (
    <main className="start">
      <form
        className="sheet narrow"
        onSubmit={(event) => {
          event.preventDefault();
          void action.run(() => onSubmit(password));
        }}
      >
        <h1>{t("password.title")}</h1>
        <p className="file-name">{name}</p>
        <p>{t("password.lead")}</p>
        <PasswordField label={t("password.label")} autoFocus value={password} onChange={setPassword} />
        <Problem error={action.error} />
        <div className="row">
          <Button look="main" type="submit" busy={action.busy} disabled={!password}>
            {t("password.submit")}
          </Button>
          <Button look="quiet" onClick={onCancel}>
            {t("common.cancel")}
          </Button>
        </div>
      </form>
    </main>
  );
}
