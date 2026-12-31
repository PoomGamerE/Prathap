import { useEffect, useRef, useState } from "react";
import { type Art, api, type SavedArt } from "../api";
import { useT } from "../i18n";
import { useSession } from "../session";
import {
  Button,
  Check,
  Dialog,
  Notice,
  Problem,
  Segments,
  SelectField,
  TextField,
  useAction,
} from "../ui/controls";
import { DrawPad } from "./DrawPad";
import { withoutPaper } from "./ink";
import { useSvgUrl } from "./SignatureFrame";

type Way = "draw" | "type" | "file" | "saved";

const FONT_NAMES: Record<string, string> = {
  charmonman: "Charmonman",
  charm: "Charm",
  mali: "Mali",
  srisakdi: "Srisakdi",
  thasadith: "Thasadith",
  "ibm-plex-sans-thai": "IBM Plex Sans Thai",
};

function kindOf(file: File): "svg" | "pdf" | "image" {
  if (file.type === "image/svg+xml" || /\.svg$/i.test(file.name)) return "svg";
  if (file.type === "application/pdf" || /\.pdf$/i.test(file.name)) return "pdf";
  return "image";
}

export function ArtDialog({ onClose, onUse }: { onClose: () => void; onUse: (art: Art) => void }) {
  const t = useT();
  const { start } = useSession();
  const action = useAction();
  const picker = useRef<HTMLInputElement>(null);
  const [way, setWay] = useState<Way>("draw");
  const [drawing, setDrawing] = useState("");
  const fonts = start.fonts.filter((font) => font !== "ibm-plex-sans-thai");
  const [name, setName] = useState("");
  const [font, setFont] = useState(fonts.includes("charmonman") ? "charmonman" : (fonts[0] ?? ""));
  const [file, setFile] = useState<File | null>(null);
  const [lift, setLift] = useState(false);
  const [ready, setReady] = useState<Art | null>(null);
  const [saved, setSaved] = useState<SavedArt[] | null>(null);
  const [keep, setKeep] = useState(false);
  const [label, setLabel] = useState("");
  const { run } = action;

  useEffect(() => {
    void api
      .get<SavedArt[]>("/artwork")
      .then((list) => {
        setSaved(list);
        if (list.length) setWay("saved");
      })
      .catch(() => setSaved([]));
  }, []);

  // Typed names and files are read by the server, which decides what they look like.
  // biome-ignore lint/correctness/useExhaustiveDependencies: `run` is not stable and must not restart this
  useEffect(() => {
    setReady(null);
    if (way === "type" && !name.trim()) return;
    if (way === "file" && !file) return;
    if (way !== "type" && way !== "file") return;
    let alive = true;
    const timer = setTimeout(
      () =>
        void run(async () => {
          let art: Art;
          if (way === "type") art = await api.art("text", name.trim(), font);
          else if (file) {
            const kind = kindOf(file);
            art = await api.art(kind, kind === "image" && lift ? await withoutPaper(file) : file);
          } else return;
          if (alive) setReady(art);
        }),
      way === "type" ? 300 : 0,
    );
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [way, name, font, file, lift]);

  const take = (given: File | undefined) => {
    if (!given) return;
    setLift(kindOf(given) === "image" && given.type !== "image/png");
    setFile(given);
    setWay("file");
  };

  // Paste a copied picture straight into the dialog.
  // biome-ignore lint/correctness/useExhaustiveDependencies: only state setters are used
  useEffect(() => {
    const paste = (event: ClipboardEvent) => {
      const given = event.clipboardData?.files[0];
      if (given) {
        event.preventDefault();
        take(given);
        return;
      }
      const text = event.clipboardData?.getData("text/plain") ?? "";
      if (/^\s*(<\?xml|<svg)/i.test(text) && !(event.target instanceof HTMLInputElement)) {
        event.preventDefault();
        take(new File([text], "clipboard.svg", { type: "image/svg+xml" }));
      }
    };
    document.addEventListener("paste", paste);
    return () => document.removeEventListener("paste", paste);
  }, []);

  const finish = () =>
    run(async () => {
      const art = way === "draw" ? await api.art("svg", drawing) : ready;
      if (!art) return;
      if (keep) {
        const kind = way === "file" && file ? kindOf(file) : way;
        const { id } = await api.post<{ id: string }>("/artwork", {
          id: art.id,
          label: label.trim() || (way === "type" ? name.trim() : t(`art.${way}`)),
          kind,
        });
        onUse({ ...art, id });
      } else onUse(art);
    });

  const usable = way === "draw" ? drawing !== "" : ready !== null;
  return (
    <Dialog title={t("art.title")} onClose={onClose} wide>
      <Segments
        className="ways"
        label={t("art.title")}
        value={way}
        options={(["draw", "type", "file", "saved"] as const).map((value) => ({
          value,
          label: t(`art.${value}`),
        }))}
        onChange={(next) => {
          action.clear();
          setWay(next);
        }}
      />

      {/* Kept mounted: looking at another tab must not lose a drawing. */}
      <div hidden={way !== "draw"}>
        <DrawPad onChange={setDrawing} />
      </div>

      {way === "type" && (
        <>
          <TextField
            label={t("art.typeName")}
            placeholder={t("art.typePlaceholder")}
            value={name}
            maxLength={120}
            autoComplete="name"
            onChange={setName}
          />
          <SelectField
            label={t("art.font")}
            value={font}
            onChange={setFont}
            options={fonts.map((value) => ({ value, label: FONT_NAMES[value] ?? value }))}
          />
          <ArtPreview art={ready} />
        </>
      )}

      {way === "file" && (
        // biome-ignore lint/a11y/noStaticElementInteractions: dropping is an extra; the button does the same
        <div
          onDragOver={(event) => event.preventDefault()}
          onDrop={(event) => {
            event.preventDefault();
            take(event.dataTransfer.files[0]);
          }}
        >
          <input
            ref={picker}
            type="file"
            hidden
            accept=".svg,.pdf,image/png,image/jpeg,image/webp,image/svg+xml,application/pdf"
            onChange={(event) => take(event.target.files?.[0])}
          />
          <div className="row">
            <Button onClick={() => picker.current?.click()}>{t("art.fileButton")}</Button>
            {file && <span className="file-name">{file.name}</span>}
          </div>
          <p className="help">{t("art.fileHelp")}</p>
          {file && kindOf(file) === "image" && (
            <Check label={t("art.removeBackground")} checked={lift} onChange={setLift} />
          )}
          <ArtPreview art={ready} />
          {!!ready?.dropped?.length && (
            <Notice tone="warn">{t("art.dropped", { items: ready.dropped.join(", ") })}</Notice>
          )}
        </div>
      )}

      {way === "saved" && (
        <ul className="saved">
          {saved?.map((art) => (
            <li key={art.id}>
              <button type="button" className="pick" onClick={() => onUse(art)}>
                <ArtImage svg={art.svg} alt="" />
                <span>{art.label}</span>
              </button>
              <Button
                look="quiet"
                aria-label={`${t("common.delete")} ${art.label}`}
                onClick={() =>
                  run(async () => {
                    await api.remove(`/artwork/${art.id}`);
                    setSaved((list) => list?.filter((other) => other.id !== art.id) ?? null);
                  })
                }
              >
                {t("common.delete")}
              </Button>
            </li>
          ))}
          {saved && !saved.length && <li className="help">{t("art.savedEmpty")}</li>}
        </ul>
      )}

      <Problem error={action.error} />

      {way !== "saved" && (
        <footer className="dialog-actions">
          <Check label={t("art.keep")} checked={keep} onChange={setKeep} />
          {keep && (
            <TextField
              label={t("art.keepName")}
              optional
              maxLength={100}
              value={label}
              onChange={setLabel}
            />
          )}
          <Button look="main" disabled={!usable} busy={action.busy} onClick={finish}>
            {t("art.use")}
          </Button>
        </footer>
      )}
    </Dialog>
  );
}

export function ArtImage({ svg, alt }: { svg: string; alt: string }) {
  const url = useSvgUrl(svg);
  return url ? <img src={url} alt={alt} /> : null;
}

function ArtPreview({ art }: { art: Art | null }) {
  return <div className="art-preview">{art && <ArtImage svg={art.svg} alt="" />}</div>;
}
