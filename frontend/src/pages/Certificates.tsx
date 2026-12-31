import { useCallback, useEffect, useRef, useState } from "react";
import { api, type Credential, type Device, saveBlob, toBase64 } from "../api";
import { CertificateFacts } from "../desk/SignatureList";
import { formatDate, useLanguage } from "../i18n";
import { useSession } from "../session";
import {
  Button,
  CopyButton,
  Dialog,
  Notice,
  PasswordField,
  Problem,
  SelectField,
  TextField,
  useAction,
} from "../ui/controls";

type Open = "import" | "create" | "pair" | null;

export function Certificates() {
  const { t, language } = useLanguage();
  const [credentials, setCredentials] = useState<Credential[] | null>(null);
  const [devices, setDevices] = useState<Device[]>([]);
  const [open, setOpen] = useState<Open>(null);
  const [exporting, setExporting] = useState<Credential | null>(null);
  const [asking, setAsking] = useState<{ text: string; path: string } | null>(null);
  const action = useAction();

  const refresh = useCallback(async () => {
    const [keys, computers] = await Promise.all([
      api.get<Credential[]>("/credentials"),
      api.get<Device[]>("/devices"),
    ]);
    setCredentials(keys);
    setDevices(computers);
    return computers;
  }, []);
  // biome-ignore lint/correctness/useExhaustiveDependencies: load once
  useEffect(() => void action.run(async () => void (await refresh())), []);

  const done = () => {
    setOpen(null);
    void refresh();
  };

  return (
    <main className="page-body">
      <h1>{t("certs.title")}</h1>
      <p className="lead">{t("certs.lead")}</p>
      <div className="row">
        <Button look="main" onClick={() => setOpen("import")}>
          {t("certs.import")}
        </Button>
        <Button onClick={() => setOpen("pair")}>{t("certs.pair")}</Button>
        <Button onClick={() => setOpen("create")}>{t("certs.create")}</Button>
      </div>
      <Problem error={action.error} />
      {credentials && !credentials.length && <p className="empty">{t("certs.empty")}</p>}
      <ul className="entries">
        {credentials?.map((credential) => (
          <Entry
            key={credential.id}
            credential={credential}
            onChange={refresh}
            onExport={() => setExporting(credential)}
            onDelete={() =>
              setAsking({
                text: t("certs.deleteAsk", { name: credential.label }),
                path: `/credentials/${credential.id}`,
              })
            }
          />
        ))}
      </ul>

      {devices.length > 0 && (
        <section>
          <h2>{t("device.title")}</h2>
          <ul className="entries">
            {devices.map((device) => (
              <li key={device.id} className="line">
                <span>
                  {device.name}
                  <span className="help">
                    {device.online
                      ? t("device.online")
                      : t("device.offline", { date: formatDate(device.seen, language) })}
                  </span>
                </span>
                <Button
                  look="quiet"
                  onClick={() =>
                    setAsking({
                      text: t("device.removeAsk", { name: device.name }),
                      path: `/devices/${device.id}`,
                    })
                  }
                >
                  {t("device.remove")}
                </Button>
              </li>
            ))}
          </ul>
        </section>
      )}

      {open === "import" && <ImportDialog onClose={() => setOpen(null)} onDone={done} />}
      {open === "create" && <CreateDialog onClose={() => setOpen(null)} onDone={done} />}
      {open === "pair" && <PairDialog onClose={done} refresh={refresh} known={devices} />}
      {exporting && <ExportDialog credential={exporting} onClose={() => setExporting(null)} />}
      {asking && (
        <Dialog title={t("common.delete")} onClose={() => setAsking(null)}>
          <p>{asking.text}</p>
          <Problem error={action.error} />
          <div className="row">
            <Button
              look="danger"
              busy={action.busy}
              onClick={() =>
                void action.run(async () => {
                  await api.remove(asking.path);
                  setAsking(null);
                  await refresh();
                })
              }
            >
              {t("common.delete")}
            </Button>
            <Button onClick={() => setAsking(null)}>{t("common.cancel")}</Button>
          </div>
        </Dialog>
      )}
    </main>
  );
}

function Entry({
  credential,
  onChange,
  onExport,
  onDelete,
}: {
  credential: Credential;
  onChange: () => Promise<unknown>;
  onExport: () => void;
  onDelete: () => void;
}) {
  const { t, language } = useLanguage();
  const action = useAction();
  const picker = useRef<HTMLInputElement>(null);
  const { certificate } = credential;
  const tone = { ok: "", expiring: "warn", expired: "bad", not_yet: "warn" }[certificate.validity];
  const day = certificate.validity === "not_yet" ? certificate.not_before : certificate.not_after;
  return (
    <li>
      <h2>{credential.label}</h2>
      <p className="kind">
        {t(`certs.kind.${credential.kind}`)}
        {credential.kind === "device" &&
          ` · ${t(credential.online ? "device.online" : "key.offline")}`}
      </p>
      <p className={tone}>
        {t(`certs.validity.${certificate.validity}`, { date: formatDate(day, language, false) })}
      </p>
      {!certificate.can_sign_documents && <Notice tone="warn">{t("certs.notForSigning")}</Notice>}
      {credential.kind === "self_signed" && <p className="help">{t("key.selfSignedNote")}</p>}
      {!certificate.self_signed && !credential.chain_complete && (
        <p className="help">{t("certs.chainShort")}</p>
      )}
      <details>
        <summary>{t("sig.details")}</summary>
        <CertificateFacts certificate={certificate} />
        {credential.chain.length > 0 && (
          <>
            <h3>{t("sig.chain")}</h3>
            <ol className="chain">
              {credential.chain.map((c) => (
                <li key={c.sha256}>
                  {c.subject}
                  <span className="help">
                    {t(`certs.validity.${c.validity}`, {
                      date: formatDate(c.validity === "not_yet" ? c.not_before : c.not_after, language, false),
                    })}
                  </span>
                </li>
              ))}
            </ol>
            {credential.chain_complete && <p className="help">{t("certs.chainOk")}</p>}
          </>
        )}
        <div className="row">
          <a className="button plain" href={`/api/credentials/${credential.id}/certificate`} download>
            {t("certs.download")}
          </a>
          {!certificate.self_signed && (
            <>
              <input
                ref={picker}
                type="file"
                hidden
                accept=".cer,.crt,.pem,.p7b,.der"
                onChange={(event) => {
                  const file = event.target.files?.[0];
                  event.target.value = "";
                  if (!file) return;
                  void action.run(async () => {
                    await api.post(`/credentials/${credential.id}/chain`, { data: await toBase64(file) });
                    await onChange();
                  });
                }}
              />
              <Button onClick={() => picker.current?.click()}>{t("certs.addChain")}</Button>
            </>
          )}
          {credential.kind !== "device" && <Button onClick={onExport}>{t("certs.export")}</Button>}
          {credential.kind !== "device" && (
            <Button look="danger" onClick={onDelete}>
              {t("common.delete")}
            </Button>
          )}
        </div>
        <p className="help">{t("certs.downloadHelp")}</p>
        <Problem error={action.error} />
      </details>
    </li>
  );
}

function ImportDialog({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const { t } = useLanguage();
  const action = useAction();
  const picker = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [password, setPassword] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [label, setLabel] = useState("");
  return (
    <Dialog title={t("certs.import")} onClose={onClose}>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          if (!file) return;
          void action.run(async () => {
            await api.post("/credentials/p12", {
              data: await toBase64(file),
              password,
              passphrase,
              label: label.trim(),
            });
            onDone();
          });
        }}
      >
        <input
          ref={picker}
          type="file"
          hidden
          accept=".p12,.pfx,application/x-pkcs12"
          onChange={(event) => setFile(event.target.files?.[0] ?? null)}
        />
        <div className="row">
          <Button onClick={() => picker.current?.click()}>{t("key.file")}</Button>
          {file && <span className="file-name">{file.name}</span>}
        </div>
        <PasswordField
          label={t("import.password")}
          help={t("import.passwordHelp")}
          value={password}
          onChange={setPassword}
        />
        <PasswordField
          label={t("import.passphrase")}
          help={t("import.passphraseHelp")}
          autoComplete="new-password"
          value={passphrase}
          onChange={setPassphrase}
        />
        <TextField
          label={t("import.label")}
          optional
          help={t("import.labelHelp")}
          maxLength={100}
          value={label}
          onChange={setLabel}
        />
        <Problem error={action.error} />
        <Button look="main" type="submit" busy={action.busy} disabled={!file || !passphrase}>
          {t("import.submit")}
        </Button>
      </form>
    </Dialog>
  );
}

const KINDS = {
  rsa3072: "RSA 3072",
  rsa4096: "RSA 4096",
  p256: "ECDSA P-256",
  p384: "ECDSA P-384",
} as const;

function CreateDialog({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const { t } = useLanguage();
  const action = useAction();
  const [form, setForm] = useState({
    name: "",
    organization: "",
    email: "",
    country: "TH",
    kind: "rsa3072",
    years: "5",
    passphrase: "",
  });
  const set = (key: keyof typeof form) => (value: string) =>
    setForm((current) => ({ ...current, [key]: value }));
  return (
    <Dialog title={t("certs.create")} onClose={onClose}>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          void action.run(async () => {
            await api.post("/credentials/self-signed", {
              ...form,
              country: form.country.toUpperCase(),
              years: Number(form.years),
            });
            onDone();
          });
        }}
      >
        <Notice>{t("create.note")}</Notice>
        <TextField label={t("create.name")} maxLength={64} autoComplete="name" value={form.name} onChange={set("name")} />
        <TextField label={t("create.organization")} optional maxLength={64} value={form.organization} onChange={set("organization")} />
        <TextField label={t("create.email")} optional type="email" maxLength={120} value={form.email} onChange={set("email")} />
        <div className="columns">
          <TextField label={t("create.country")} maxLength={2} value={form.country} onChange={set("country")} />
          <SelectField
            label={t("create.years")}
            value={form.years}
            onChange={set("years")}
            options={["1", "2", "3", "5", "10"].map((value) => ({ value, label: value }))}
          />
        </div>
        <SelectField
          label={t("create.kind")}
          value={form.kind}
          onChange={set("kind")}
          options={Object.entries(KINDS).map(([value, label]) => ({ value, label }))}
        />
        <PasswordField
          label={t("import.passphrase")}
          help={t("import.passphraseHelp")}
          autoComplete="new-password"
          value={form.passphrase}
          onChange={set("passphrase")}
        />
        <Problem error={action.error} />
        <Button look="main" type="submit" busy={action.busy} disabled={!form.name.trim() || !form.passphrase}>
          {t("create.submit")}
        </Button>
      </form>
    </Dialog>
  );
}

function ExportDialog({ credential, onClose }: { credential: Credential; onClose: () => void }) {
  const { t } = useLanguage();
  const action = useAction();
  const [passphrase, setPassphrase] = useState("");
  return (
    <Dialog title={t("certs.export")} onClose={onClose}>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          void action.run(async () => {
            const file = await api.blob(`/credentials/${credential.id}/export`, { passphrase });
            saveBlob(file, `${credential.label}.p12`);
            onClose();
          });
        }}
      >
        <p>{t("export.lead")}</p>
        <PasswordField label={t("key.passphrase")} autoFocus value={passphrase} onChange={setPassphrase} />
        <Problem error={action.error} />
        <Button look="main" type="submit" busy={action.busy} disabled={!passphrase}>
          {t("certs.export")}
        </Button>
      </form>
    </Dialog>
  );
}

function PairDialog({
  onClose,
  refresh,
  known,
}: {
  onClose: () => void;
  refresh: () => Promise<Device[]>;
  known: Device[];
}) {
  const { t } = useLanguage();
  const { start } = useSession();
  const action = useAction();
  const before = useRef(new Set(known.map((device) => device.id)));
  const [code, setCode] = useState("");
  const [connected, setConnected] = useState<Device | null>(null);
  useEffect(() => {
    if (!code || connected) return;
    const timer = setInterval(() => {
      void refresh()
        .then((devices) => {
          setConnected(devices.find((device) => !before.current.has(device.id)) ?? null);
        })
        .catch(() => undefined);
    }, 2500);
    return () => clearInterval(timer);
  }, [code, connected, refresh]);
  const programs = (system: "windows" | "linux") =>
    start.helper.filter((name) => name.includes(system));
  return (
    <Dialog title={t("pair.title")} onClose={onClose}>
      <p>{t("pair.lead")}</p>
      {start.helper.length ? (
        <ol className="steps">
          <li>
            <p>{t("pair.step1")}</p>
            <div className="row">
              {(["windows", "linux"] as const).map((system) =>
                programs(system).map((name) => (
                  <a key={name} className="button plain" href={`/api/devices/program/${name}`} download>
                    {t(`pair.${system}`)}
                    {name.includes("arm64") && " (ARM64)"}
                  </a>
                )),
              )}
            </div>
          </li>
          <li>
            <p>{t("pair.step2")}</p>
            <p className="help">{t("pair.address")}</p>
            <div className="row">
              <code>{window.location.origin}</code>
              <CopyButton text={window.location.origin} />
            </div>
            {code ? (
              <>
                <p className="help">{t("pair.code")}</p>
                <p className="match-code">{code}</p>
              </>
            ) : (
              <Button
                look="main"
                busy={action.busy}
                onClick={() =>
                  void action.run(async () => {
                    setCode((await api.post<{ code: string }>("/devices/code")).code);
                  })
                }
              >
                {t("pair.getCode")}
              </Button>
            )}
          </li>
          <li>
            <p>{t("pair.step3")}</p>
          </li>
        </ol>
      ) : (
        <Notice tone="warn">{t("pair.missing")}</Notice>
      )}
      <Problem error={action.error} />
      {code && (
        <div role="status">
          {connected ? (
            <Notice tone="good">{t("pair.connected", { name: connected.name })}</Notice>
          ) : (
            <p className="help">{t("pair.waiting")}</p>
          )}
        </div>
      )}
      {connected && (
        <Button look="main" onClick={onClose}>
          {t("common.done")}
        </Button>
      )}
    </Dialog>
  );
}
