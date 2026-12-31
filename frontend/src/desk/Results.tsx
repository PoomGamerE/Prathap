import { useEffect, useState } from "react";
import { api, type Facts, type Outcome, type Report, type Signature } from "../api";
import { type Key, useLanguage } from "../i18n";
import { useSession } from "../session";
import { Button, Notice, Problem } from "../ui/controls";
import { FocusHeading } from "./Panel";
import { SignatureList } from "./SignatureList";

export type Done = "signed" | "certified" | "timestamped";

export function ResultPanel({
  outcome,
  done,
  onAgain,
  onNew,
}: {
  outcome: Outcome;
  done: Done;
  onAgain: () => void;
  onNew: () => void;
}) {
  const { t } = useLanguage();
  const { start } = useSession();
  const { report } = outcome;
  const warnings = [...new Set(report.warnings ?? [])];
  return (
    <>
      <section>
        <FocusHeading>{t(`result.${done}`)}</FocusHeading>
        <p className="file-name">{outcome.document.name}</p>
        <p className="help">{t("result.downloadNote", { minutes: start.retention_minutes })}</p>
        <div className="row">
          {!outcome.facts.can.timestamp && <Button onClick={onAgain}>{t("result.again")}</Button>}
          <Button look="quiet" onClick={onNew}>
            {t("result.new")}
          </Button>
        </div>
      </section>
      <section>
        <h2>{t("result.integrity")}</h2>
        <ul className="facts">
          <li>{t(report.bytes_kept ? "result.bytes" : "result.rewritten")}</li>
          <li>
            {t("result.pages", { compared: report.pages.compared, pages: report.pages.pages })}
          </li>
          {report.pdfa && <li>{pdfaText(report, t)}</li>}
        </ul>
        {warnings.map((warning) => {
          const [code = "", field = ""] = warning.split(":");
          const key = `warning.${code}` as Key;
          return (
            <Notice key={warning} tone="warn">
              {t(key, { field })}
            </Notice>
          );
        })}
        {!!report.changes?.length && (
          <details>
            <summary>{t("result.changes")}</summary>
            <ul className="facts">
              {report.changes.map((change) => (
                <li key={change.text}>{change.text}</li>
              ))}
            </ul>
          </details>
        )}
      </section>
      <section>
        <SignatureList signatures={report.signatures ?? []} />
      </section>
    </>
  );
}

function pdfaText(report: Pick<Report, "pdfa">, t: ReturnType<typeof useLanguage>["t"]): string {
  const check = report.pdfa;
  if (!check) return "";
  return t(check.conforms ? "result.pdfaOk" : "result.pdfaBad", { flavour: check.flavour });
}

export function VerifyPanel({
  id,
  password,
  facts,
}: {
  id: string;
  password: string;
  facts: Facts;
}) {
  const { t } = useLanguage();
  const { start } = useSession();
  const [signatures, setSignatures] = useState<Signature[] | null>(null);
  const [pdfa, setPdfa] = useState<Report["pdfa"]>(null);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    let alive = true;
    setSignatures(null);
    setError(null);
    api
      .post<{ signatures: Signature[] }>(`/documents/${id}/verify`, { password })
      .then((result) => alive && setSignatures(result.signatures))
      .catch((problem: unknown) => alive && setError(problem));
    if (facts.pdfa && start.pdfa) {
      api
        .post<NonNullable<Report["pdfa"]>>(`/documents/${id}/pdfa/${facts.pdfa}`)
        .then((result) => alive && setPdfa({ ...result, flavour: facts.pdfa }))
        .catch(() => undefined);
    }
    return () => {
      alive = false;
    };
  }, [id, password, facts.pdfa, start.pdfa]);
  return (
    <section aria-busy={!signatures && !error}>
      <Problem error={error} />
      {!signatures && !error && <p className="help">{t("common.loading")}</p>}
      {pdfa && (
        <Notice tone={pdfa.conforms ? "good" : "warn"}>{pdfaText({ pdfa }, t)}</Notice>
      )}
      {signatures && <SignatureList signatures={signatures} />}
    </section>
  );
}
