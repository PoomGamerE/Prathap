import { useEffect, useRef, useState } from "react";
import { type Credential, type Facts, toBase64, type Tsa } from "../api";
import { formatDate, useLanguage } from "../i18n";
import { useSession } from "../session";
import {
  Button,
  Check,
  Notice,
  PasswordField,
  Radios,
  Segments,
  SelectField,
  TextField,
} from "../ui/controls";
import { ArtDialog, ArtImage } from "./ArtDialog";
import {
  blocks,
  CHANGES,
  type Changes,
  changesOf,
  type Draft,
  effectiveLayout,
  type Layout,
  lockTooWide,
  ONE_TIME,
  PRINTING,
  type Printing,
  type Task,
} from "./options";

interface Props {
  task: Task;
  facts: Facts;
  draft: Draft;
  change: (patch: Partial<Draft>) => void;
  credentials: Credential[];
  tsas: Tsa[];
}

export function SignPanel(props: Props) {
  return (
    <>
      <KeySection {...props} />
      <LookSection {...props} />
      <PermissionSection {...props} />
      <LevelSection {...props} />
      <ProtectSection {...props} />
      <MoreSection {...props} />
    </>
  );
}

function KeySection({ draft, change, credentials }: Props) {
  const { t, language } = useLanguage();
  const { go } = useSession();
  const picker = useRef<HTMLInputElement>(null);
  const [tooLarge, setTooLarge] = useState(false);
  const chosen = credentials.find((credential) => credential.id === draft.key);
  const name = (credential: Credential) => {
    const { validity, not_after } = credential.certificate;
    const slot =
      credential.kind === "device" ? ` · ${t("key.yubikey", { slot: credential.slot ?? "" })}` : "";
    const age =
      validity === "expired"
        ? ` · ${t("certs.validity.expired", { date: formatDate(not_after, language, false) })}`
        : "";
    return `${credential.label}${slot}${age}`;
  };
  return (
    <section>
      <h2>{t("key.title")}</h2>
      {!credentials.length && draft.key !== ONE_TIME && <p>{t("key.none")}</p>}
      <SelectField
        label={t("key.title")}
        value={draft.key}
        onChange={(key) => change({ key, passphrase: "", file: null })}
        options={[
          ...(draft.key ? [] : [{ value: "", label: "–" }]),
          ...credentials.map((credential) => ({
            value: credential.id,
            label: name(credential),
            disabled: credential.certificate.validity === "expired",
          })),
          { value: ONE_TIME, label: t("key.once") },
        ]}
      />
      {draft.key === ONE_TIME && (
        <>
          <input
            ref={picker}
            type="file"
            hidden
            accept=".p12,.pfx,application/x-pkcs12"
            onChange={async (event) => {
              const file = event.target.files?.[0];
              event.target.value = "";
              if (!file) return;
              const fits = file.size < 1_000_000;
              setTooLarge(!fits);
              change({ file: fits ? { name: file.name, data: await toBase64(file) } : null });
            }}
          />
          <div className="row">
            <Button id="need-file" onClick={() => picker.current?.click()}>
              {t("key.file")}
            </Button>
            {draft.file && <span className="file-name">{draft.file.name}</span>}
          </div>
          {tooLarge && <Notice tone="bad">{t("error.p12_invalid")}</Notice>}
          <PasswordField
            label={t("key.filePassword")}
            value={draft.passphrase}
            onChange={(passphrase) => change({ passphrase })}
          />
        </>
      )}
      {chosen && chosen.kind !== "device" && (
        <PasswordField
          label={t("key.passphrase")}
          name="passphrase"
          value={draft.passphrase}
          onChange={(passphrase) => change({ passphrase })}
        />
      )}
      {chosen?.kind === "device" && (
        <Notice tone={chosen.online ? "good" : "warn"}>
          {t(chosen.online ? "key.online" : "key.offline")}
        </Notice>
      )}
      {chosen?.certificate.validity === "expiring" && (
        <Notice tone="warn">
          {t("key.expiring", { date: formatDate(chosen.certificate.not_after, language, false) })}
        </Notice>
      )}
      {chosen?.certificate.self_signed && <p className="help">{t("key.selfSignedNote")}</p>}
      {!credentials.length && (
        <Button onClick={() => go("/certificates")}>{t("key.add")}</Button>
      )}
    </section>
  );
}

function LookSection({ draft, change, facts }: Props) {
  const { t } = useLanguage();
  const [choosing, setChoosing] = useState(false);
  const layout = effectiveLayout(draft);
  const layouts: Layout[] = draft.art ? ["side", "below", "graphic"] : [];
  const show = (patch: Partial<Draft["show"]>) => change({ show: { ...draft.show, ...patch } });
  return (
    <section>
      <h2>{t("look.title")}</h2>
      <Segments
        label={t("look.title")}
        value={draft.visible ? "visible" : "invisible"}
        options={[
          { value: "visible", label: t("look.visible") },
          { value: "invisible", label: t("look.invisible") },
        ]}
        onChange={(value) => change({ visible: value === "visible" })}
      />
      {!!facts.empty_fields.length && (
        <SelectField
          label={t("look.existing")}
          value={draft.field}
          onChange={(field) =>
            change({ field, ...(field && facts.signatures.length ? { final: false } : {}) })
          }
          options={[
            { value: "", label: t("look.newField") },
            ...facts.empty_fields.map((field) => ({
              value: field.name,
              label:
                field.visible && field.page !== null
                  ? t("look.fieldOnPage", { name: field.name, page: field.page + 1 })
                  : t("look.fieldHidden", { name: field.name }),
            })),
          ]}
        />
      )}
      {!draft.visible && <p className="help">{t("look.invisibleNote")}</p>}
      {draft.visible && (
        <>
          {!draft.field && draft.frame && (
            <>
              <p className="help">{t("look.placement")}</p>
              {facts.pages.length > 1 && (
                <SelectField
                  label={t("look.page")}
                  value={String(draft.frame.page)}
                  onChange={(page) =>
                    draft.frame && change({ frame: { ...draft.frame, page: Number(page) } })
                  }
                  options={facts.pages.map((_, index) => ({
                    value: String(index),
                    label: String(index + 1),
                  }))}
                />
              )}
            </>
          )}
          <div className="art-choice">
            {draft.art ? (
              <>
                <button
                  type="button"
                  className="art-button"
                  aria-label={`${t("look.art")}: ${t("look.artChange")}`}
                  onClick={() => setChoosing(true)}
                >
                  <ArtImage svg={draft.art.svg} alt="" />
                </button>
                <div className="row">
                  <Button onClick={() => setChoosing(true)}>{t("look.artChange")}</Button>
                  <Button look="quiet" onClick={() => change({ art: null })}>
                    {t("look.artNone")}
                  </Button>
                </div>
              </>
            ) : (
              <button type="button" className="art-button empty" onClick={() => setChoosing(true)}>
                {t("look.artChoose")}
              </button>
            )}
          </div>
          {layouts.length > 0 && (
            <SelectField
              label={t("look.layout")}
              value={layout}
              onChange={(value) => change({ layout: value as Layout })}
              options={layouts.map((value) => ({ value, label: t(`look.layout.${value}`) }))}
            />
          )}
          {layout !== "graphic" && (
            <>
              <fieldset className="checks">
                <legend>{t("look.include")}</legend>
                <Check label={t("look.name")} checked={draft.show.name} onChange={(name) => show({ name })} />
                <Check label={t("look.date")} checked={draft.show.date} onChange={(date) => show({ date })} />
                <Check
                  label={t("look.reason")}
                  checked={draft.show.reason}
                  onChange={(reason) => show({ reason })}
                />
                <Check
                  label={t("look.location")}
                  checked={draft.show.location}
                  onChange={(location) => show({ location })}
                />
                <Check
                  label={t("look.issuer")}
                  checked={draft.show.issuer}
                  onChange={(issuer) => show({ issuer })}
                />
                <Check label={t("look.border")} checked={draft.border} onChange={(border) => change({ border })} />
                <Check
                  label={t("look.english")}
                  checked={draft.english}
                  onChange={(english) => change({ english })}
                />
              </fieldset>
              {draft.show.reason && (
                <TextField
                  label={t("more.reason")}
                  optional
                  placeholder={t("more.reasonPlaceholder")}
                  maxLength={300}
                  value={draft.reason}
                  onChange={(reason) => change({ reason })}
                />
              )}
              {draft.show.location && (
                <TextField
                  label={t("more.location")}
                  optional
                  maxLength={300}
                  value={draft.location}
                  onChange={(location) => change({ location })}
                />
              )}
              {draft.show.name && (
                <TextField
                  label={t("look.displayName")}
                  optional
                  help={t("look.displayNameHelp")}
                  maxLength={200}
                  value={draft.displayName}
                  onChange={(displayName) => change({ displayName })}
                />
              )}
            </>
          )}
        </>
      )}
      {choosing && (
        <ArtDialog
          onClose={() => setChoosing(false)}
          onUse={(art) => {
            change({ art });
            setChoosing(false);
          }}
        />
      )}
    </section>
  );
}

function PermissionSection({ draft, change, facts, task }: Props) {
  const { t } = useLanguage();
  const { start } = useSession();
  const blocked = blocks(draft, facts, start.pdfa).final;
  return (
    <section>
      <Check
        label={t(task === "certify" ? "final.titleCertify" : "final.title")}
        help={t(blocked ?? (task === "certify" ? "final.textCertify" : "final.text"))}
        checked={draft.final}
        disabled={blocked !== null}
        onChange={(final) => change({ final })}
      />
      {task === "certify" && !draft.final && (
        <Radios
          legend={t("permit.title")}
          value={draft.permission}
          onChange={(permission) => change({ permission })}
          options={([2, 3] as const).map((value) => ({
            value,
            label: t(`permit.${value}`),
            help: t(`permit.${value}Text`),
          }))}
        />
      )}
    </section>
  );
}

function LevelSection({ draft, change }: Props) {
  const { t } = useLanguage();
  return (
    <section>
      <h2>{t("level.title")}</h2>
      <SelectField
        label={t("sig.level")}
        value={draft.level}
        help={
          <>
            {t(`level.${draft.level}Text`)}
            {draft.level !== "b" && <> {t("level.network")}</>}
          </>
        }
        onChange={(level) => {
          const long = level === "lt" || level === "lta";
          change({ level: level as Draft["level"], ...(long ? { format: "pades" as const } : {}) });
        }}
        options={(["lta", "lt", "t", "b"] as const).map((value) => ({
          value,
          label: t(`level.${value}`),
        }))}
      />
    </section>
  );
}

function ProtectSection({ draft, change, facts, task }: Props) {
  const { t } = useLanguage();
  const { start } = useSession();
  const blocked = blocks(draft, facts, start.pdfa);
  const mode = task === "certify" ? "certify" : "sign";
  const opens = draft.lockFor !== "edit";
  const limits = draft.lockFor !== "open";
  const allow = (patch: Partial<Draft["allow"]>) => change({ allow: { ...draft.allow, ...patch } });
  return (
    <section>
      <Check
        label={t(task === "certify" ? "lock.titleCertify" : "lock.title")}
        help={blocked.lock ? t(blocked.lock) : t("lock.text")}
        checked={draft.lock}
        disabled={blocked.lock !== null}
        onChange={(lock) => change({ lock })}
      />
      {draft.lock && (
        <div className="indent">
          <Radios
            legend={t("lock.for")}
            value={draft.lockFor}
            onChange={(lockFor) => change({ lockFor })}
            options={(["edit", "open", "both"] as const).map((value) => ({
              value,
              label: t(`lock.for.${value}`),
              help: t(`lock.for.${value}Text`),
            }))}
          />
          {opens && (
            <PasswordField
              label={t("lock.open")}
              autoComplete="new-password"
              maxLength={127}
              value={draft.openPassword}
              onChange={(openPassword) => change({ openPassword })}
            />
          )}
          {limits && (
            <>
              <PasswordField
                label={t("lock.owner")}
                help={opens ? t("lock.ownerDiffers") : undefined}
                autoComplete="new-password"
                maxLength={127}
                value={draft.ownerPassword}
                onChange={(ownerPassword) => change({ ownerPassword })}
              />
              <SelectField
                label={t("lock.changes")}
                value={changesOf(draft, mode)}
                onChange={(changes) => allow({ changes: changes as Changes })}
                options={CHANGES.map((value) => ({ value, label: t(`lock.changes.${value}`) }))}
              />
              {lockTooWide(draft, mode) && <Notice tone="warn">{t("lock.tooWide")}</Notice>}
              <SelectField
                label={t("lock.print")}
                value={draft.allow.print}
                onChange={(print) => allow({ print: print as Printing })}
                options={PRINTING.map((value) => ({ value, label: t(`lock.print.${value}`) }))}
              />
              <Check label={t("lock.copy")} checked={draft.allow.copy} onChange={(copy) => allow({ copy })} />
              <p className="help">{t("lock.allowNote")}</p>
            </>
          )}
          <Notice tone="warn">{t(opens ? "lock.keep" : "lock.keepEdit")}</Notice>
        </div>
      )}
      <Check
        label={t("pdfa.title")}
        help={
          blocked.pdfa
            ? t(blocked.pdfa)
            : facts.pdfa && !draft.pdfa
              ? t("pdfa.already", { flavour: facts.pdfa })
              : t("pdfa.text")
        }
        checked={draft.pdfa !== ""}
        disabled={blocked.pdfa !== null}
        onChange={(on) => change({ pdfa: on ? "2b" : "" })}
      />
      {draft.pdfa && (
        <div className="indent">
          <Radios
            legend="PDF/A"
            value={draft.pdfa}
            onChange={(pdfa) => change({ pdfa })}
            options={[
              { value: "2b" as const, label: t("pdfa.2b") },
              { value: "3b" as const, label: t("pdfa.3b") },
            ]}
          />
        </div>
      )}
    </section>
  );
}

function MoreSection({ draft, change, tsas }: Props) {
  const { t } = useLanguage();
  const long = draft.level === "lt" || draft.level === "lta";
  return (
    <section>
      <details>
        <summary>{t("more.title")}</summary>
        {!(draft.visible && draft.show.reason) && (
          <TextField
            label={t("more.reason")}
            optional
            placeholder={t("more.reasonPlaceholder")}
            maxLength={300}
            value={draft.reason}
            onChange={(reason) => change({ reason })}
          />
        )}
        {!(draft.visible && draft.show.location) && (
          <TextField
            label={t("more.location")}
            optional
            maxLength={300}
            value={draft.location}
            onChange={(location) => change({ location })}
          />
        )}
        <TextField
          label={t("more.contact")}
          optional
          help={t("more.contactHelp")}
          maxLength={300}
          value={draft.contact}
          onChange={(contact) => change({ contact })}
        />
        {draft.level !== "b" && <TsaField draft={draft} change={change} tsas={tsas} />}
        <DigestField draft={draft} change={change} />
        <SelectField
          label={t("more.format")}
          value={long ? "pades" : draft.format}
          onChange={(format) => change({ format: format as Draft["format"] })}
          options={[
            { value: "pades", label: t("more.pades") },
            { value: "cms", label: t("more.cms"), disabled: long },
          ]}
        />
      </details>
    </section>
  );
}

function TsaField({ draft, change, tsas }: Pick<Props, "draft" | "change" | "tsas">) {
  const { t } = useLanguage();
  return (
    <SelectField
      label={t("more.tsa")}
      value={draft.tsa || (tsas[0]?.id ?? "")}
      onChange={(tsa) => change({ tsa })}
      options={tsas.map((tsa) => ({ value: tsa.id, label: tsa.label }))}
    />
  );
}

function DigestField({ draft, change }: Pick<Props, "draft" | "change">) {
  const { t } = useLanguage();
  return (
    <SelectField
      label={t("more.digest")}
      value={draft.digest}
      onChange={(digest) => change({ digest: digest as Draft["digest"] })}
      options={[
        { value: "sha256", label: "SHA-256" },
        { value: "sha384", label: "SHA-384" },
        { value: "sha512", label: "SHA-512" },
      ]}
    />
  );
}

export function TimestampPanel({ draft, change, tsas }: Props) {
  const { t } = useLanguage();
  const { go } = useSession();
  return (
    <section>
      {tsas.length ? (
        <TsaField draft={draft} change={change} tsas={tsas} />
      ) : (
        <>
          <Notice tone="warn">{t("error.tsa_missing")}</Notice>
          <Button onClick={() => go("/settings")}>{t("nav.settings")}</Button>
        </>
      )}
      <Check label={t("stamp.ltv")} checked={draft.ltv} onChange={(ltv) => change({ ltv })} />
      <DigestField draft={draft} change={change} />
      <p className="help">{t("level.network")}</p>
    </section>
  );
}

/** Moves focus to a heading that just replaced what the reader was looking at. */
export function FocusHeading({ children }: { children: string }) {
  const ref = useRef<HTMLHeadingElement>(null);
  useEffect(() => ref.current?.focus(), []);
  return (
    <h2 ref={ref} tabIndex={-1} className="big">
      {children}
    </h2>
  );
}
