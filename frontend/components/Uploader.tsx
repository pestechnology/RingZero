"use client";

import { useRef, useState } from "react";
import { Upload, FileText, X, ArrowRight, Play } from "lucide-react";

export interface CaseMeta {
  firNo: string;
  officer: string;
  purpose: string;
}

function fmtSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function Uploader({ onSubmit }: { onSubmit: (file: File, meta: CaseMeta, runDynamic: boolean) => void }) {
  const [file, setFile] = useState<File | null>(null);
  const [drag, setDrag] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [meta, setMeta] = useState<CaseMeta>({ firNo: "", officer: "", purpose: "" });
  const [runDynamic, setRunDynamic] = useState(true);
  const inputRef = useRef<HTMLInputElement>(null);

  function accept(f: File | undefined | null) {
    if (!f) return;
    if (!/\.(apk|xapk)$/i.test(f.name)) {
      setErr("Please select a valid .apk file.");
      return;
    }
    setErr(null);
    setFile(f);
  }

  const handleSubmit = () => {
    if (file) onSubmit(file, meta, runDynamic);
  };

  return (
    <div className="w-full">
      {/* Large geometric drop zone with strong shapes */}
      <div
        onDragOver={(e) => { e.preventDefault(); setDrag(true); }}
        onDragLeave={() => setDrag(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDrag(false);
          accept(e.dataTransfer.files?.[0]);
        }}
        onClick={() => inputRef.current?.click()}
        role="button"
        tabIndex={0}
        onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && inputRef.current?.click()}
        className={`group flex cursor-pointer flex-col items-center justify-center rounded-2xl border-2 p-14 text-center transition-all ${
          drag
            ? "border-[color:var(--accent)] bg-[color:var(--accent-tint)]"
            : "border-line-strong bg-panel hover:border-[color:var(--accent)]"
        }`}
      >
        <input
          ref={inputRef}
          type="file"
          accept=".apk,.xapk,application/vnd.android.package-archive"
          className="hidden"
          onChange={(e) => accept(e.target.files?.[0])}
        />

        {/* Icon container shape */}
        <div className="mb-7 grid h-[82px] w-[82px] place-items-center rounded-2xl border border-[color:var(--accent)]/25 bg-[color:var(--accent-tint)] text-[color:var(--accent)]">
          <Upload size={40} strokeWidth={2.25} />
        </div>

        <div className="font-display text-[22px] font-semibold tracking-[-0.02em] text-ink">
          Drop APK here
        </div>
        <div className="mt-1 text-[15px] text-ink/80">or click anywhere to select</div>


      </div>

      {err && <div className="mt-3 text-center text-[14px] text-crit">{err}</div>}

      {/* Selected file card, clean geometric */}
      {file && (
        <div className="rise mt-4 flex items-center gap-4 rounded-2xl border border-line bg-panel px-5 py-[15px]">
          <div className="grid h-11 w-11 shrink-0 place-items-center rounded-xl bg-sunken text-[color:var(--accent)]">
            <FileText size={21} />
          </div>
          <div className="min-w-0 flex-1">
            <div className="truncate font-medium text-[15px] text-ink leading-tight">{file.name}</div>
            <div className="font-mono text-[12.5px] text-muted mt-px">{fmtSize(file.size)}</div>
          </div>
          <button
            onClick={(e) => { e.stopPropagation(); setFile(null); if (inputRef.current) inputRef.current.value = ""; }}
            className="rounded-xl p-2.5 text-faint hover:bg-sunken hover:text-ink"
            aria-label="Remove file"
          >
            <X size={19} />
          </button>
        </div>
      )}



      {/* Dynamic-detonation toggle */}
      <button
        type="button"
        role="switch"
        aria-checked={runDynamic}
        onClick={() => setRunDynamic((v) => !v)}
        className="mt-4 flex w-full items-center gap-3 rounded-2xl border border-line bg-panel px-5 py-4 text-left transition-colors hover:bg-sunken"
      >
        <div className="grid h-10 w-10 shrink-0 place-items-center rounded-xl bg-[color:var(--accent-tint)] text-[color:var(--accent)]">
          <Play size={18} />
        </div>
        <div className="min-w-0 flex-1">
          <div className="text-[14.5px] font-semibold text-ink">Run controlled detonation</div>
          <div className="text-[12.5px] text-muted">
            Detonate in the sealed sandbox to recover the live C2 endpoint. Off = static only (inconclusive).
          </div>
        </div>
        <span
          className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors ${
            runDynamic ? "bg-[color:var(--accent)]" : "bg-[color:var(--line-strong)]"
          }`}
        >
          <span
            className={`inline-block h-5 w-5 transform rounded-full bg-white shadow transition-transform ${
              runDynamic ? "translate-x-5" : "translate-x-0.5"
            }`}
          />
        </span>
      </button>

      {/* Strong primary CTA button */}
      <button
        disabled={!file}
        onClick={handleSubmit}
        className="mt-4 flex w-full items-center justify-center gap-3 rounded-2xl bg-[color:var(--accent)] py-[17px] text-[15.5px] font-semibold tracking-[-0.2px] text-white active:bg-[color:var(--accent-strong)] disabled:cursor-not-allowed disabled:bg-[color:var(--line-strong)] disabled:text-faint transition"
      >
        {runDynamic ? "BEGIN ANALYSIS + DETONATION" : "BEGIN STATIC ANALYSIS"} <ArrowRight size={19} />
      </button>


    </div>
  );
}

