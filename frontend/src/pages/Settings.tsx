import { useCallback, useEffect, useRef, useState } from "react";
import { SignOut } from "../App";
import {
  type AuditEntry,
  api,
  type Certificate,
  type Level,
  toBase64,
  type Tsa,
  type TsaTest,
} from "../api";
import { useSvgUrl } from "../desk/SignatureFrame";
import { formatDate, lookup, useLanguage } from "../i18n";
import { useSession } from "../session";
import {
  Button,
  Dialog,
  Notice,
  PasswordField,
  Problem,
  SelectField,
  TextField,
  useAction,
} from "../ui/controls";

export function Settings() {
  const { t, language, setLanguage } = useLanguage();
  const { start } = useSession();
  return (
    <main className="page-body">
      <h1>{t("settings.title")}</h1>
      <div className="row narrow-only">
        <Button onClick={() => setLanguage(language === "th" ? "en" : "th")}>{t("nav.language")}</Button>
        <SignOut />
      </div>
      <Providers />
      <Roots />
      <Security />
      <Activity />
      <p className="help">{t("settings.version", { version: start.version })}</p>
    </main>
  );
}

function Providers() {
  const { t } = useLanguage();
  const { start, refresh: reload } = useSession();
  const action = useAction();
  const [items, setItems] = useState<Tsa[]>([]);
  const [adding, setAdding] = useState(false);
  const refresh = useCallback(async () => setItems(await api.get<Tsa[]>("/tsa")), []);
  // biome-ignore lint/correctness/useExhaustiveDependencies: load once
  useEffect(() => void action.run(refresh), []);
  return (
    <section>
      <h2>{t("settings.tsa")}</h2>
      <p className="help">{t("settings.tsaLead")}</p>
      <ul className="entries">
        {items.map((item, index) => (
          <Provider key={item.id} item={item} first={index === 0} refresh={refresh} />
        ))}
      </ul>
      <Problem error={action.error} />
      <Button onClick={() => setAdding(true)}>{t("settings.tsaAdd")}</Button>
      <SelectField
        label={t("settings.level")}
        value={start.level}
        onChange={(level) =>
          void action.run(async () => {
            await api.patch("/preferences", { level });
            await reload();
          })
        }
        options={(["lta", "lt", "t", "b"] as Level[]).map((value) => ({
          value,
          label: t(`level.${value}`),
        }))}
      />
      {adding && (
        <AddProvider
          onClose={() => setAdding(false)}
          onDone={() => {
            setAdding(false);
            void refresh();
          }}
        />
      )}
    </section>
  );
}

function Provider({
  item,
  first,
  refresh,
}: {
  item: Tsa;
  first: boolean;
  refresh: () => Promise<void>;
}) {
  const { t } = useLanguage();
  const action = useAction();
  const [test, setTest] = useState<TsaTest | null>(null);
  const issuer = test?.chain.at(-1)?.subject ?? "";
  return (
    <li>
      <div className="line">
        <span>
          <strong>{item.label}</strong>
          {first && <span className="tag">{t("settings.tsaDefault")}</span>}
          <span className="help url">{item.url}</span>
        </span>
        <span className="row">
          <Button
            busy={action.busy}
            onClick={() =>
              void action.run(async () => {
                setTest(null);
                setTest(await api.post<TsaTest>(`/tsa/${item.id}/test`));
              })
            }
          >
            {t(action.busy ? "settings.tsaTesting" : "settings.tsaTest")}
          </Button>
          {!first && (
            <Button
              look="quiet"
              onClick={() =>
                void action.run(async () => {
                  await api.post(`/tsa/${item.id}/default`);
                  await refresh();
                })
              }
            >
              {t("settings.tsaMakeDefault")}
            </Button>
          )}
          <Button
            look="quiet"
            aria-label={`${t("common.delete")} ${item.label}`}
            onClick={() =>
              void action.run(async () => {
                await api.remove(`/tsa/${item.id}`);
                await refresh();
              })
            }
          >
            {t("common.delete")}
          </Button>
        </span>
      </div>
      <Problem error={action.error} />
      {test &&
        (test.status === "trusted" ? (
          <Notice tone="good">
            {t("settings.tsaOk", { ms: test.elapsed_ms, name: test.chain[0]?.subject ?? item.label })}
          </Notice>
        ) : (
          <Notice tone="warn">
            {test.status === "tsa_untrusted" ? (
              <>
                <p>{t("settings.tsaUntrusted", { name: issuer })}</p>
                {test.root && (
                  <Button
                    onClick={() =>
                      void action.run(async () => {
                        await api.post("/roots", { data: test.root });
                        setTest(await api.post<TsaTest>(`/tsa/${item.id}/test`));
                      })
                    }
                  >
                    {t("settings.tsaTrust")}
                  </Button>
                )}
              </>
            ) : (
              lookup(t, `error.${test.status}`, "error.tsa_invalid")
            )}
          </Notice>
        ))}
    </li>
  );
}

function AddProvider({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const { t } = useLanguage();
  const action = useAction();
  const [form, setForm] = useState({ label: "", url: "", username: "", password: "" });
  const set = (key: keyof typeof form) => (value: string) =>
    setForm((current) => ({ ...current, [key]: value }));
  return (
    <Dialog title={t("settings.tsaAdd")} onClose={onClose}>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          void action.run(async () => {
            await api.post("/tsa", { ...form, url: form.url.trim() });
            onDone();
          });
        }}
      >
        <TextField label={t("settings.tsaLabel")} maxLength={60} value={form.label} onChange={set("label")} />
        <TextField
          label={t("settings.tsaUrl")}
          inputMode="url"
          autoCapitalize="none"
          spellCheck={false}
          placeholder="https://"
          maxLength={500}
          value={form.url}
          onChange={set("url")}
        />
        <TextField
          label={t("settings.tsaUser")}
          optional
          autoComplete="off"
          autoCapitalize="none"
          value={form.username}
          onChange={set("username")}
        />
        <PasswordField label={t("settings.tsaPassword")} optional value={form.password} onChange={set("password")} />
        <Problem error={action.error} />
        <Button look="main" type="submit" busy={action.busy} disabled={!form.label.trim() || !form.url.trim()}>
          {t("common.add")}
        </Button>
      </form>
    </Dialog>
  );
}

function Roots() {
  const { t, language } = useLanguage();
  const action = useAction();
  const picker = useRef<HTMLInputElement>(null);
  const [roots, setRoots] = useState<Certificate[] | null>(null);
  const refresh = useCallback(async () => setRoots(await api.get<Certificate[]>("/roots")), []);
  // biome-ignore lint/correctness/useExhaustiveDependencies: load once
  useEffect(() => void action.run(refresh), []);
  return (
    <section>
      <h2>{t("settings.roots")}</h2>
      <p className="help">{t("settings.rootsLead")}</p>
      <ul className="entries">
        {roots?.map((root) => (
          <li key={root.sha256} className="line">
            <span>
              {root.subject}
              <span className="help">
                {t("certs.validity.ok", { date: formatDate(root.not_after, language, false) })}
              </span>
            </span>
            <Button
              look="quiet"
              aria-label={`${t("common.delete")} ${root.subject}`}
              onClick={() =>
                void action.run(async () => {
                  await api.remove(`/roots/${root.sha256}`);
                  await refresh();
                })
              }
            >
              {t("common.delete")}
            </Button>
          </li>
        ))}
        {roots && !roots.length && <li className="help">{t("settings.rootsEmpty")}</li>}
      </ul>
      <Problem error={action.error} />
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
            await api.post("/roots", { data: await toBase64(file) });
            await refresh();
          });
        }}
      />
      <Button onClick={() => picker.current?.click()}>{t("settings.rootsAdd")}</Button>
    </section>
  );
}

function Security() {
  const { t } = useLanguage();
  const { start } = useSession();
  const others = useAction();
  const [open, setOpen] = useState<"password" | "totp" | null>(null);
  const [message, setMessage] = useState<"settings.passwordChanged" | "settings.logoutOthersDone" | null>(null);
  return (
    <section>
      <h2>{t("settings.security")}</h2>
      <ul className="entries">
        <li className="line">
          <span>
            {t("settings.totp")}
            <span className="help">{t(start.totp ? "settings.totpOn" : "settings.totpOff")}</span>
          </span>
          <Button onClick={() => setOpen("totp")}>
            {t(start.totp ? "settings.totpDisable" : "settings.totpEnable")}
          </Button>
        </li>
        <li className="line">
          <span>{t("login.password")}</span>
          <Button onClick={() => setOpen("password")}>{t("settings.changePassword")}</Button>
        </li>
      </ul>
      <Button
        busy={others.busy}
        onClick={() =>
          void others.run(async () => {
            await api.post("/account/logout-others");
            setMessage("settings.logoutOthersDone");
          })
        }
      >
        {t("settings.logoutOthers")}
      </Button>
      <Problem error={others.error} />
      <div role="status">{message && <Notice tone="good">{t(message)}</Notice>}</div>
      {open === "password" && (
        <ChangePassword
          onClose={() => setOpen(null)}
          onDone={() => {
            setOpen(null);
            setMessage("settings.passwordChanged");
          }}
        />
      )}
      {open === "totp" && <Totp onClose={() => setOpen(null)} />}
    </section>
  );
}

function ChangePassword({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const { t } = useLanguage();
  const action = useAction();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  return (
    <Dialog title={t("settings.changePassword")} onClose={onClose}>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          void action.run(async () => {
            await api.post("/account/password", { current, new: next });
            onDone();
          });
        }}
      >
        <PasswordField
          label={t("settings.currentPassword")}
          autoComplete="current-password"
          value={current}
          onChange={setCurrent}
        />
        <PasswordField
          label={t("settings.newPassword")}
          help={t("setup.passwordHelp")}
          autoComplete="new-password"
          value={next}
          onChange={setNext}
        />
        <Problem error={action.error} />
        <Button look="main" type="submit" busy={action.busy} disabled={!current || !next}>
          {t("common.save")}
        </Button>
      </form>
    </Dialog>
  );
}

function Totp({ onClose }: { onClose: () => void }) {
  const { t } = useLanguage();
  const { start, refresh } = useSession();
  const [turningOff] = useState(start.totp);
  const action = useAction();
  const [password, setPassword] = useState("");
  const [setup, setSetup] = useState<{ svg: string; secret: string } | null>(null);
  const [code, setCode] = useState("");
  const [recovery, setRecovery] = useState<string[] | null>(null);
  const picture = useSvgUrl(setup?.svg ?? "");
  const finish = () => {
    void refresh();
    onClose();
  };
  if (recovery) {
    return (
      <Dialog title={t("settings.totp")} onClose={finish}>
        <Notice tone="warn">{t("settings.totpRecovery")}</Notice>
        <ul className="recovery">
          {recovery.map((item) => (
            <li key={item}>
              <code>{item}</code>
            </li>
          ))}
        </ul>
        <Button look="main" onClick={finish}>
          {t("common.done")}
        </Button>
      </Dialog>
    );
  }
  return (
    <Dialog title={t("settings.totp")} onClose={onClose}>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          void action.run(async () => {
            if (turningOff) {
              await api.post("/account/totp/disable", { password });
              finish();
            } else if (!setup) {
              setSetup(await api.post("/account/totp/begin", { password }));
            } else {
              const done = await api.post<{ recovery: string[] }>("/account/totp/confirm", {
                code: code.trim(),
              });
              setRecovery(done.recovery);
            }
          });
        }}
      >
        {setup ? (
          <>
            <p>{t("settings.totpScan")}</p>
            {picture && <img className="qr" src={picture} alt="QR" />}
            <code className="fingerprint">{setup.secret.match(/.{1,4}/g)?.join(" ")}</code>
            <TextField
              label={t("settings.totpCode")}
              inputMode="numeric"
              autoComplete="one-time-code"
              autoFocus
              maxLength={6}
              value={code}
              onChange={setCode}
            />
          </>
        ) : (
          <PasswordField
            label={t("settings.currentPassword")}
            autoComplete="current-password"
            autoFocus
            value={password}
            onChange={setPassword}
          />
        )}
        <Problem error={action.error} />
        <Button
          look={turningOff ? "danger" : "main"}
          type="submit"
          busy={action.busy}
          disabled={setup ? !code : !password}
        >
          {t(turningOff ? "settings.totpDisable" : "settings.totpEnable")}
        </Button>
      </form>
    </Dialog>
  );
}

function Activity() {
  const { t, language } = useLanguage();
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  useEffect(() => {
    void api
      .get<AuditEntry[]>("/audit")
      .then(setEntries)
      .catch(() => undefined);
  }, []);
  return (
    <section>
      <details>
        <summary>{t("settings.activity")}</summary>
        <ul className="activity">
          {entries.map((entry) => (
            <li key={entry.id}>
              <span>{lookup(t, `event.${entry.event}`, "common.optional")}</span>
              <span className="help">
                {formatDate(entry.at, language)} · {entry.address}
              </span>
            </li>
          ))}
        </ul>
      </details>
    </section>
  );
}
