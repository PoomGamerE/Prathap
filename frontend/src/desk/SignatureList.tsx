import type { Certificate, Signature, Verdict } from "../api";
import { formatDate, lookup, useLanguage } from "../i18n";
import { Notice } from "../ui/controls";

const TONES: Record<Verdict, "good" | "warn" | "bad"> = {
  valid: "good",
  untrusted: "warn",
  unknown: "warn",
  revoked: "bad",
  altered: "bad",
  broken: "bad",
};

export function SignatureList({ signatures }: { signatures: Signature[] }) {
  const { t } = useLanguage();
  if (!signatures.length) return <Notice>{t("sig.none")}</Notice>;
  return (
    <ol className="signatures">
      {signatures.map((signature) => (
        <SignatureItem key={signature.field} signature={signature} />
      ))}
    </ol>
  );
}

function SignatureItem({ signature: s }: { signature: Signature }) {
  const { t, language } = useLanguage();
  const time = s.timestamp;
  const who = s.certificate?.subject || (s.kind === "timestamp" ? time?.by : "") || s.field;
  const rows: [string, string][] = [];
  if (time) {
    rows.push([t("sig.stampedAt"), formatDate(time.time, language)]);
    if (s.kind !== "timestamp") rows.push(["", t("sig.stampedBy", { name: time.by })]);
  } else if (s.claimed_time) rows.push([t("sig.signedAt"), formatDate(s.claimed_time, language)]);
  if (s.reason_given) rows.push([t("sig.reason"), s.reason_given]);
  if (s.location) rows.push([t("sig.location"), s.location]);
  if (s.permission) {
    rows.push([t("sig.permission"), lookup(t, `permit.${s.permission}`, "permit.1")]);
  }
  if (s.changes) {
    rows.push([t("sig.changes"), lookup(t, `sig.changes.${s.changes}`, "sig.changes.other")]);
  }
  if (s.level && s.kind !== "timestamp") {
    rows.push([t("sig.level"), lookup(t, `sig.level.${s.level}`, "sig.level.b")]);
  }
  return (
    <li>
      <p className={`verdict ${TONES[s.verdict]}`}>{t(`sig.${s.verdict}`)}</p>
      <h3>{who}</h3>
      <p className="kind">{t(`sig.kind.${s.kind}`)}</p>
      {s.own && s.verdict === "valid" ? (
        <p className="help">{t("sig.own")}</p>
      ) : (
        s.verdict !== "valid" && s.reason && <p>{lookup(t, `why.${s.reason}`, "why.other")}</p>
      )}
      <Rows rows={rows} />
      {s.certificate && (
        <details>
          <summary>{t("sig.details")}</summary>
          <CertificateFacts certificate={s.certificate} />
          {!!s.chain?.length && (
            <>
              <h4>{t("sig.chain")}</h4>
              <ol className="chain">
                {s.chain.map((certificate) => (
                  <li key={certificate.sha256}>
                    {certificate.subject}
                    <span className="help">
                      {t("certs.validity.ok", { date: formatDate(certificate.not_after, language, false) })}
                    </span>
                  </li>
                ))}
              </ol>
            </>
          )}
        </details>
      )}
    </li>
  );
}

export function Rows({ rows }: { rows: [string, string][] }) {
  return (
    <dl className="rows">
      {rows.map(([label, value]) => (
        <div key={label + value}>
          <dt>{label}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function CertificateFacts({ certificate: c }: { certificate: Certificate }) {
  const { t, language } = useLanguage();
  const day = (value: string) => formatDate(value, language, false);
  return (
    <>
      <Rows
        rows={[
          [t("sig.issuer"), c.issuer],
          [t("sig.validity"), `${day(c.not_before)} – ${day(c.not_after)}`],
          [t("create.kind"), c.key],
        ]}
      />
      <p className="help">{t("sig.fingerprint")}</p>
      <code className="fingerprint">{c.sha256.match(/.{1,4}/g)?.join(" ")}</code>
    </>
  );
}
