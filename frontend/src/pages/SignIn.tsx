import { useState } from "react";
import { ApiError, api } from "../api";
import { useLanguage } from "../i18n";
import { timezone, useSession } from "../session";
import { Button, PasswordField, Problem, TextField, useAction } from "../ui/controls";

export function Setup() {
  const { t, language } = useLanguage();
  const { refresh } = useSession();
  const action = useAction();
  const [token, setToken] = useState("");
  const [password, setPassword] = useState("");
  const [repeat, setRepeat] = useState("");
  const differs = repeat !== "" && password !== repeat;
  return (
    <main className="start">
      <form
        className="sheet narrow"
        onSubmit={(event) => {
          event.preventDefault();
          void action.run(async () => {
            await api.post("/setup", { token: token.trim(), password, timezone, language });
            await refresh();
          });
        }}
      >
        <h1>{t("setup.title")}</h1>
        <p>{t("setup.lead")}</p>
        <TextField
          label={t("setup.token")}
          help={t("setup.tokenHelp")}
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          value={token}
          onChange={setToken}
        />
        <PasswordField
          label={t("setup.password")}
          help={t("setup.passwordHelp")}
          autoComplete="new-password"
          value={password}
          onChange={setPassword}
        />
        <PasswordField
          label={t("setup.repeat")}
          help={differs ? t("setup.mismatch") : undefined}
          aria-invalid={differs}
          autoComplete="new-password"
          value={repeat}
          onChange={setRepeat}
        />
        <Problem error={action.error} />
        <Button
          look="main"
          type="submit"
          busy={action.busy}
          disabled={!token || !password || password !== repeat}
        >
          {t("setup.submit")}
        </Button>
      </form>
    </main>
  );
}

export function Login() {
  const { t } = useLanguage();
  const { refresh } = useSession();
  const action = useAction();
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [second, setSecond] = useState(false);
  return (
    <main className="start">
      <form
        className="sheet narrow"
        onSubmit={(event) => {
          event.preventDefault();
          void action.run(async () => {
            try {
              await api.post("/login", { password, code: code.trim() });
            } catch (error) {
              if (error instanceof ApiError && error.code === "totp_needed" && !second) {
                setSecond(true);
                return;
              }
              throw error;
            }
            await refresh();
          });
        }}
      >
        <h1>{t("login.title")}</h1>
        <PasswordField
          label={t("login.password")}
          autoComplete="current-password"
          autoFocus
          value={password}
          onChange={setPassword}
        />
        {second && (
          <TextField
            label={t("login.code")}
            help={t("login.codeHelp")}
            autoComplete="one-time-code"
            autoCapitalize="none"
            autoFocus
            value={code}
            onChange={setCode}
          />
        )}
        <Problem error={action.error} />
        <Button look="main" type="submit" busy={action.busy} disabled={!password || (second && !code)}>
          {t("login.submit")}
        </Button>
      </form>
    </main>
  );
}
