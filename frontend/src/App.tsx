import { lazy, Suspense, useCallback, useEffect, useMemo, useState } from "react";
import { api, type Start, whenSignedOut } from "./api";
import { type Language, LanguageContext, translator, useT } from "./i18n";
import { Certificates } from "./pages/Certificates";
import { Login, Setup } from "./pages/SignIn";
import { Settings } from "./pages/Settings";
import { SessionContext } from "./session";
import { Button, Problem } from "./ui/controls";

const Desk = lazy(() => import("./desk/Desk"));
const PAGES = ["/", "/certificates", "/settings"] as const;

export function App() {
  const [start, setStart] = useState<Start | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [language, setLanguage] = useState<Language>("th");
  const [path, setPath] = useState(window.location.pathname);
  const t = useMemo(() => translator(language), [language]);

  const refresh = useCallback(async () => {
    try {
      const next = await api.get<Start>("/start");
      setStart(next);
      setLanguage(next.language);
      setError(null);
    } catch (problem) {
      setError(problem);
    }
  }, []);

  useEffect(() => {
    void refresh();
    whenSignedOut(() => void refresh());
    const back = () => setPath(window.location.pathname);
    window.addEventListener("popstate", back);
    return () => window.removeEventListener("popstate", back);
  }, [refresh]);

  useEffect(() => {
    document.documentElement.lang = language;
    document.title = t("app.name");
  }, [language, t]);

  const go = useCallback((next: string) => {
    window.history.pushState(null, "", next);
    setPath(next);
    window.scrollTo(0, 0);
  }, []);

  const choose = useCallback(
    (next: Language) => {
      setLanguage(next);
      if (start?.signed_in) void api.patch("/preferences", { language: next }).catch(() => undefined);
    },
    [start?.signed_in],
  );

  const words = useMemo(() => ({ language, t, setLanguage: choose }), [language, t, choose]);
  const session = useMemo(() => (start ? { start, refresh, go } : null), [start, refresh, go]);
  const page = PAGES.find((candidate) => candidate === path) ?? "/";
  const other = language === "th" ? "en" : "th";

  return (
    <LanguageContext value={words}>
      <SessionContext value={session}>
        <header className="top">
          <span className="brand">
            <img src="/icon.svg" alt="" width="24" height="24" />
            {t("app.name")}
          </span>
          {start?.signed_in && (
            <nav aria-label={t("app.name")}>
              {(
                [
                  ["/", "nav.desk"],
                  ["/certificates", "nav.certificates"],
                  ["/settings", "nav.settings"],
                ] as const
              ).map(([target, key]) => (
                <a
                  key={target}
                  href={target}
                  aria-current={page === target ? "page" : undefined}
                  onClick={(event) => {
                    if (event.metaKey || event.ctrlKey) return;
                    event.preventDefault();
                    go(target);
                  }}
                >
                  {t(key)}
                </a>
              ))}
            </nav>
          )}
          <span className="spacer" />
          <span className={start?.signed_in ? "wide-only" : ""}>
            <Button look="quiet" lang={other} onClick={() => choose(other)}>
              {t("nav.language")}
            </Button>
          </span>
          {start?.signed_in && (
            <span className="wide-only">
              <SignOut />
            </span>
          )}
        </header>
        {!start && error !== null && (
          <main className="start">
            <div className="sheet narrow">
              <Problem error={error} />
              <Button onClick={() => void refresh()}>{t("common.retry")}</Button>
            </div>
          </main>
        )}
        {start && !start.signed_in && (start.setup_needed ? <Setup /> : <Login />)}
        {start?.signed_in && (
          <>
            {/* The desk stays mounted, so an open document survives a visit to another page. */}
            <div className="screen" hidden={page !== "/"}>
              <Suspense fallback={<p className="loading">{t("common.loading")}</p>}>
                <Desk active={page === "/"} />
              </Suspense>
            </div>
            {page === "/certificates" && <Certificates />}
            {page === "/settings" && <Settings />}
          </>
        )}
      </SessionContext>
    </LanguageContext>
  );
}

export function SignOut() {
  const t = useT();
  return (
    <Button
      look="quiet"
      onClick={() => {
        // A full reload drops every document and password this page still holds.
        void api.post("/logout").finally(() => window.location.assign("/"));
      }}
    >
      {t("nav.logout")}
    </Button>
  );
}
